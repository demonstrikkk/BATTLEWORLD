"""NOMAD GLADIATOR - the source-patching Blue defender.

Two FSM-aligned steps are exposed both on ``BlueAgent`` and as module-level
functions:

* ``diagnose(target_file_path, poe_evidence, failed_feedback=None) -> dict``
  Reads the target source file, verified PoE evidence, and any prior failed
  patch traceback / Gate 2 regression feedback, then asks OpenAI for a
  structured diagnosis (through Future AGI Model Hub when ``FI_MODEL`` is
  set, otherwise OpenAI). Transient API failures (timeouts, connection errors,
  rate limits, 5xx) are retried at most twice (3 attempts total); an
  unrecoverable failure raises ``BlueAgentError("ABORTED_AGENT_ERROR")``.

* ``patch(target_repo_path, target_file_path, diagnosis, reload_cmd=None) -> dict``
  Asks the configured model backend for a complete, minimal patched version of the target file,
  writes it to the sandbox repo, and returns::

      {"diff": "<git diff>", "changed_files": [...], "status": "PATCHED" | "SYNTAX_ERROR" | "CRASH", ...}

  On ``SYNTAX_ERROR`` or ``CRASH`` the original file is restored automatically
  (``reverted=True``) while the failed patch's diff is still returned for the
  Dual-Gate Verifier / HITL brief. On ``PATCHED`` the change stays in the
  working tree so Rii's verifier can run Gate 1 + Gate 2 and revert it itself
  with ``git checkout`` if Gate 2 fails.

No target paths or attack answers are hard-coded here: callers always pass
``target_repo_path``, ``target_file_path``, and the real PoE/diagnosis data.
"""

from __future__ import annotations

import ast
import json
import logging
import re
import subprocess
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from opentelemetry.trace import Status, StatusCode

from agents.llm_backend import fi_model, futureagi_chat_completion
from telemetry.tracing import fsm_span, set_span_attributes

logger = logging.getLogger(__name__)

AGENT_NAME = "NOMAD GLADIATOR"
AGENT_ALIAS = "NomadGladiator"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL = "gpt-4.1-mini"
DIAGNOSE_SPAN_NAME = "BLUE_DIAGNOSE.nomad_gladiator"
PATCH_SPAN_NAME = "BLUE_PATCH.nomad_gladiator"
ABORTED_AGENT_ERROR = "ABORTED_AGENT_ERROR"
MAX_RETRIES = 2  # initial call + at most 2 retries = 3 attempts

MAX_SOURCE_PROMPT_CHARS = 60_000
MAX_POE_PROMPT_CHARS = 12_000
MAX_FEEDBACK_CHARS = 30_000
MAX_FEEDBACK_ITEM_CHARS = 6_000
MAX_FEEDBACK_ITEMS = 20

_DIAGNOSE_SYSTEM_PROMPT = """You are NOMAD GLADIATOR, the source-patching Blue agent in an autonomous Red vs. Blue security arena.

You receive three things:
1. The full source code of one target file.
2. Verified Proof-of-Exploit (PoE) evidence showing a real exploit that was observed.
3. Prior failed patch feedback (tracebacks, Gate 1 failures, or Gate 2 functional-regression failures), if any.

Produce a precise diagnosis of the root cause and a minimal, targeted fix strategy for THIS file. The fix must preserve all legitimate application behavior and existing APIs. Reject cheating approaches: never delete or disable routes, never return a blanket 403/401 for everyone, never bypass authentication globally, never hard-code responses for specific attacker inputs or canaries.

Return ONLY one JSON object with these keys:
{
  "cwe": "relevant CWE identifier if known, else empty string",
  "root_cause": "concise technical explanation of why the exploit works in this file",
  "fix_strategy": "exact minimal code change to make in this file",
  "target_symbol": "function/class/route to change",
  "safe_behavior": "how legitimate users are still served correctly after the fix",
  "confidence": 0.0,
  "notes": "anything the patcher must be careful about"
}
root_cause and fix_strategy must be non-empty strings."""

_PATCH_SYSTEM_PROMPT = """You are NOMAD GLADIATOR, the source-patching Blue agent in an autonomous Red vs. Blue security arena.

You receive the diagnosis of a verified vulnerability and the complete current contents of one target file. Apply the smallest correct fix that stops the root cause while preserving every legitimate behavior.

Hard rules:
- Return the COMPLETE patched contents of this single file; do not omit unchanged code.
- Make a real targeted change; do not return the file unchanged.
- Preserve routes, response schemas, status codes, imports, and legitimate functionality.
- Never delete or comment out a route, never add a global 403/401, never disable authentication or input handling for everyone, and never special-case specific probe/canary strings.
- Do not touch or propose edits to any other file.

Return ONLY one JSON object:
{
  "patched_code": "the complete patched file content",
  "explanation": "one or two sentences describing the targeted fix"
}"""


class BlueAgentError(RuntimeError):
    """Unrecoverable Blue agent failure (message is always ABORTED_AGENT_ERROR)."""

    def __init__(self) -> None:
        super().__init__(ABORTED_AGENT_ERROR)


def _is_transient(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True
    name = type(exc).__name__
    if "Timeout" in name:
        return True
    if name in {
        "APIConnectionError",
        "APITimeoutError",
        "RateLimitError",
        "InternalServerError",
        "ServiceUnavailableError",
        "ConnectError",
        "NetworkError",
    }:
        return True
    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int) and (status_code in {408, 409, 429} or status_code >= 500):
        return True
    return False


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str, sort_keys=True))


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    marker = "\n...[truncated]..."
    keep = max(0, limit - len(marker))
    return text[:keep] + marker


def _extract_content(response: Any) -> str:
    choices = getattr(response, "choices", None) or []
    if not choices:
        return ""
    message = getattr(choices[0], "message", None)
    content = getattr(message, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            text = part.get("text") if isinstance(part, Mapping) else getattr(part, "text", None)
            if isinstance(text, str):
                parts.append(text)
        return "".join(parts)
    return ""


def _parse_json_object(text: Any) -> dict[str, Any] | None:
    if not isinstance(text, str):
        return None
    candidate = text.strip()
    if not candidate:
        return None
    if candidate.startswith("```"):
        candidate = re.sub(r"^```(?:json)?\s*", "", candidate, flags=re.IGNORECASE)
        candidate = re.sub(r"\s*```$", "", candidate)
    try:
        parsed = json.loads(candidate)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _strip_code_fence(text: str) -> str:
    candidate = text.strip()
    match = re.match(
        r"^```[^\n]*\r?\n(.*?)\r?\n```\s*$", candidate, flags=re.DOTALL
    )
    return match.group(1) if match else text


def _prepare_candidate(raw_code: str, original_text: str) -> str:
    """Remove wrapping fences and normalise line endings to the original file."""
    code = _strip_code_fence(raw_code)
    use_crlf = "\r\n" in original_text
    newline = "\r\n" if use_crlf else "\n"
    normalized = code.replace("\r\n", "\n").replace("\r", "\n")
    if original_text.endswith("\n") and not normalized.endswith("\n"):
        normalized += "\n"
    if use_crlf:
        normalized = normalized.replace("\n", "\r\n")
    return normalized


def _feedback_entries(failed_feedback: Any) -> list[dict[str, Any]]:
    if not failed_feedback:
        return []
    if isinstance(failed_feedback, (str, bytes, Mapping)):
        items: list[Any] = [failed_feedback]
    elif isinstance(failed_feedback, Iterable):
        items = list(failed_feedback)
    else:
        items = [failed_feedback]

    entries: list[dict[str, Any]] = []
    budget = MAX_FEEDBACK_CHARS
    for index, item in enumerate(items[:MAX_FEEDBACK_ITEMS]):
        if isinstance(item, bytes):
            item = item.decode("utf-8", errors="replace")
        try:
            detail = json.dumps(_json_safe(item), default=str, sort_keys=True)
        except (TypeError, ValueError):
            detail = str(item)
        if not detail.strip() or budget <= 0:
            continue
        detail = _truncate(detail, min(MAX_FEEDBACK_ITEM_CHARS, budget))
        entries.append({"index": index, "feedback": detail})
        budget -= len(detail)
    return entries


class BlueAgent:
    """NOMAD GLADIATOR: source-patching defender with git diff capture."""

    def __init__(
        self,
        tracer: Any = None,
        client: Any = None,
        model: str = MODEL,
        max_retries: int = MAX_RETRIES,
        retry_delay: float = 0.5,
        reload_timeout: float = 60.0,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.tracer = tracer
        env_model = fi_model() if client is None else None
        self.model = env_model if model == MODEL and env_model else model
        self.max_retries = max_retries
        self.retry_delay = max(0.0, float(retry_delay))
        self.reload_timeout = reload_timeout
        self._client = client
        self._use_futureagi = client is None and env_model is not None

    # --------------------------------------------------------------- OpenAI
    def _get_client(self) -> Any:
        if self._client is None:
            try:
                from openai import OpenAI

                load_dotenv(PROJECT_ROOT / ".env", override=False)
                self._client = OpenAI(timeout=60.0, max_retries=0)
            except Exception as exc:
                raise BlueAgentError() from exc
        return self._client

    def _create_completion(self, messages: list[dict[str, str]]) -> str:
        if self._use_futureagi:
            return futureagi_chat_completion(
                messages, model=self.model, temperature=0
            )
        client = self._get_client()
        response = client.chat.completions.create(
            model=self.model,
            messages=messages,
            response_format={"type": "json_object"},
            temperature=0,
        )
        return _extract_content(response)

    def _complete_json(
        self,
        messages: list[dict[str, str]],
        validate: Any,
        correction_hint: str,
    ) -> dict[str, Any]:
        """Call the model with at most ``max_retries`` retries and validate JSON.

        Transient API errors are retried with exponential backoff; malformed or
        contract-violating outputs are retried with a correction message. After
        the final attempt ``BlueAgentError("ABORTED_AGENT_ERROR")`` is raised.
        """
        conversation = list(messages)
        last_error: BaseException | None = None
        total_attempts = self.max_retries + 1
        for attempt in range(total_attempts):
            try:
                raw = self._create_completion(conversation)
            except Exception as exc:
                last_error = exc
                if not _is_transient(exc) or attempt >= self.max_retries:
                    raise BlueAgentError() from exc
                logger.warning(
                    "NOMAD GLADIATOR API call failed (%s); retrying %d/%d",
                    type(exc).__name__,
                    attempt + 1,
                    self.max_retries,
                )
                if self.retry_delay > 0:
                    time.sleep(self.retry_delay * (2**attempt))
                continue

            parsed = _parse_json_object(raw)
            problem = "response is not a JSON object" if parsed is None else validate(parsed)
            if problem is None and parsed is not None:
                return parsed

            last_error = ValueError(problem)
            logger.warning(
                "NOMAD GLADIATOR output rejected (attempt %d/%d): %s",
                attempt + 1,
                total_attempts,
                problem,
            )
            if attempt >= self.max_retries:
                break
            conversation = list(conversation)
            conversation.append(
                {"role": "assistant", "content": raw if isinstance(raw, str) else ""}
            )
            conversation.append(
                {
                    "role": "user",
                    "content": (
                        f"{correction_hint} Your previous response was invalid: {problem}. "
                        "Return only the corrected JSON object."
                    ),
                }
            )
        raise BlueAgentError() from last_error

    # ------------------------------------------------------------- diagnose
    def diagnose(
        self,
        target_file_path: str,
        poe_evidence: dict,
        failed_feedback: list[dict] | None = None,
    ) -> dict[str, Any]:
        """Diagnose the verified exploit in ``target_file_path``."""
        path = Path(target_file_path).expanduser()
        with fsm_span(
            self.tracer,
            DIAGNOSE_SPAN_NAME,
            {
                "agent.name": AGENT_NAME,
                "agent.role": "blue",
                "blue.step": "diagnose",
                "target.file": str(path),
                "blue.model": self.model,
                "blue.model_provider": (
                    "futureagi" if self._use_futureagi else "openai"
                ),
            },
        ) as span:
            try:
                source = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as exc:
                span.set_attribute("blue.aborted", True)
                span.set_status(Status(StatusCode.ERROR, ABORTED_AGENT_ERROR))
                raise BlueAgentError() from exc

            try:
                poe_json = json.dumps(_json_safe(poe_evidence), default=str, sort_keys=True)
            except (TypeError, ValueError):
                poe_json = json.dumps({"evidence": str(poe_evidence)}, sort_keys=True)
            feedback = _feedback_entries(failed_feedback)
            payload = {
                "target_file": str(path),
                "source_code": _truncate(source, MAX_SOURCE_PROMPT_CHARS),
                "source_truncated": len(source) > MAX_SOURCE_PROMPT_CHARS,
                "poe_evidence": _truncate(poe_json, MAX_POE_PROMPT_CHARS),
                "failed_feedback": feedback,
            }
            messages = [
                {"role": "system", "content": _DIAGNOSE_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(payload, default=str, sort_keys=True)},
            ]

            def _validate(parsed: dict[str, Any]) -> str | None:
                for key in ("root_cause", "fix_strategy"):
                    value = parsed.get(key)
                    if not isinstance(value, str) or not value.strip():
                        return f"{key} must be a non-empty string"
                return None

            try:
                parsed = self._complete_json(
                    messages,
                    _validate,
                    "Return a diagnosis JSON object with non-empty root_cause and fix_strategy.",
                )
            except BlueAgentError:
                span.set_attribute("blue.aborted", True)
                span.set_status(Status(StatusCode.ERROR, ABORTED_AGENT_ERROR))
                raise

            diagnosis = dict(parsed)
            for key, default in (
                ("cwe", ""),
                ("target_symbol", ""),
                ("safe_behavior", ""),
                ("confidence", None),
                ("notes", ""),
            ):
                diagnosis.setdefault(key, default)
            diagnosis["target_file"] = str(path)
            diagnosis["agent"] = AGENT_NAME
            diagnosis["model"] = self.model

            set_span_attributes(
                span,
                {
                    "diagnosis.cwe": diagnosis.get("cwe"),
                    "diagnosis.root_cause": diagnosis.get("root_cause"),
                    "diagnosis.fix_strategy": diagnosis.get("fix_strategy"),
                    "diagnosis.prior_feedback_count": len(feedback),
                    "blue.outcome": "DIAGNOSED",
                },
            )
            return diagnosis

    # ---------------------------------------------------------------- patch
    @staticmethod
    def _run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                ["git", *args],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BlueAgentError() from exc

    def _resolve_patch_paths(
        self, target_repo_path: str, target_file_path: str
    ) -> tuple[Path, Path, Path, str]:
        repo_root = Path(target_repo_path).expanduser().resolve()
        if not repo_root.is_dir():
            raise ValueError(f"target_repo_path is not a directory: {target_repo_path}")
        target_input = Path(target_file_path).expanduser()
        target_path = (
            target_input if target_input.is_absolute() else repo_root / target_input
        ).resolve()
        try:
            target_path.relative_to(repo_root)
        except ValueError as exc:
            raise ValueError("target_file_path must resolve inside target_repo_path") from exc
        if not target_path.is_file():
            raise ValueError(f"target_file_path is not a file: {target_file_path}")

        top = self._run_git(["rev-parse", "--show-toplevel"], cwd=repo_root)
        if top.returncode != 0:
            raise ValueError(f"target_repo_path is not a git repository: {target_repo_path}")
        git_root = Path(top.stdout.strip()).resolve()
        try:
            rel_path = target_path.relative_to(git_root).as_posix()
        except ValueError as exc:
            raise ValueError("target_file_path is outside the git repository") from exc

        tracked = self._run_git(["ls-files", "--error-unmatch", "--", rel_path], cwd=git_root)
        if tracked.returncode != 0:
            raise ValueError(f"target_file_path is not tracked by git: {rel_path}")
        return repo_root, target_path, git_root, rel_path

    def _run_reload(self, reload_cmd: str, repo_root: Path) -> tuple[str, str | None]:
        try:
            proc = subprocess.run(
                reload_cmd,
                shell=True,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.reload_timeout,
            )
        except subprocess.TimeoutExpired:
            return "CRASH", f"reload_cmd timed out after {self.reload_timeout}s"
        except OSError as exc:
            return "CRASH", f"reload_cmd could not start: {exc}"
        if proc.returncode == 0:
            return "PATCHED", None
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
        tail = combined[-1000:]
        if any(
            token in combined
            for token in ("SyntaxError", "IndentationError", "TabError", "ParseError", "parse error")
        ):
            return "SYNTAX_ERROR", f"reload_cmd reported a syntax error (exit {proc.returncode}): {tail}"
        return "CRASH", f"reload_cmd failed with exit code {proc.returncode}: {tail}"

    def patch(
        self,
        target_repo_path: str,
        target_file_path: str,
        diagnosis: dict,
        reload_cmd: str | None = None,
    ) -> dict[str, Any]:
        """Write a targeted fix to the sandbox repo and capture its ``git diff``."""
        with fsm_span(
            self.tracer,
            PATCH_SPAN_NAME,
            {
                "agent.name": AGENT_NAME,
                "agent.role": "blue",
                "blue.step": "patch",
                "target.repo": str(target_repo_path),
                "target.file": str(target_file_path),
                "blue.model": self.model,
                "blue.model_provider": (
                    "futureagi" if self._use_futureagi else "openai"
                ),
            },
        ) as span:
            repo_root, target_path, git_root, rel_path = self._resolve_patch_paths(
                target_repo_path, target_file_path
            )
            try:
                original_bytes = target_path.read_bytes()
                original_text = original_bytes.decode("utf-8")
            except (OSError, UnicodeError) as exc:
                span.set_status(Status(StatusCode.ERROR, ABORTED_AGENT_ERROR))
                raise BlueAgentError() from exc

            payload = {
                "target_file": rel_path,
                "diagnosis": _json_safe(diagnosis),
                "current_file": original_text,
            }
            messages = [
                {"role": "system", "content": _PATCH_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(payload, default=str, sort_keys=True)},
            ]

            def _validate(parsed: dict[str, Any]) -> str | None:
                raw_code = parsed.get("patched_code")
                if not isinstance(raw_code, str) or not raw_code.strip():
                    return "patched_code must be a non-empty string with the complete patched file"
                if _prepare_candidate(raw_code, original_text) == original_text:
                    return "patched_code is identical to the current file; apply a real targeted fix"
                return None

            try:
                parsed = self._complete_json(
                    messages,
                    _validate,
                    "Return a patch JSON object with a complete, changed patched_code string.",
                )
            except BlueAgentError:
                span.set_attribute("blue.aborted", True)
                span.set_status(Status(StatusCode.ERROR, ABORTED_AGENT_ERROR))
                raise

            candidate = _prepare_candidate(str(parsed["patched_code"]), original_text)
            summary = str(parsed.get("explanation") or "").strip()

            try:
                target_path.write_bytes(candidate.encode("utf-8"))
            except OSError as exc:
                span.set_status(Status(StatusCode.ERROR, ABORTED_AGENT_ERROR))
                raise BlueAgentError() from exc

            diff = ""
            status = "CRASH"
            error_message: str | None = None
            try:
                diff_proc = self._run_git(["diff", "--", rel_path], cwd=git_root)
                if diff_proc.returncode != 0:
                    error_message = f"git diff failed: {diff_proc.stderr.strip()[:500]}"
                else:
                    diff = diff_proc.stdout
                    if target_path.suffix.lower() == ".py":
                        try:
                            ast.parse(candidate, filename=rel_path)
                        except SyntaxError as exc:
                            status = "SYNTAX_ERROR"
                            error_message = f"SyntaxError: {exc}"
                    if status != "SYNTAX_ERROR":
                        if reload_cmd:
                            status, error_message = self._run_reload(reload_cmd, repo_root)
                        elif not diff.strip():
                            error_message = "git diff produced no output after writing the patched file"
                        else:
                            status = "PATCHED"
            finally:
                if status != "PATCHED":
                    # Auto-revert broken/cheating patches; failed diff is still returned.
                    try:
                        target_path.write_bytes(original_bytes)
                    except OSError:
                        logger.exception("Could not restore original file %s", target_path)

            changed_files = [rel_path] if diff.strip() else []
            result: dict[str, Any] = {
                "diff": diff,
                "changed_files": changed_files,
                "status": status,
                "summary": summary,
                "error": error_message,
                "reverted": status != "PATCHED",
            }
            set_span_attributes(
                span,
                {
                    "patch.status": status,
                    "patch.changed_files": changed_files,
                    "patch.diff_bytes": len(diff),
                    "patch.reverted": status != "PATCHED",
                    "blue.outcome": status,
                },
            )
            if error_message:
                span.add_event("patch.error", {"message": error_message[:1000]})
            return result


#: Flavor alias requested by the team: the Blue agent is "NOMAD GLADIATOR".
NomadGladiator = BlueAgent


def diagnose(
    target_file_path: str,
    poe_evidence: dict,
    failed_feedback: list[dict] | None = None,
) -> dict[str, Any]:
    """Module-level convenience wrapper around ``BlueAgent().diagnose(...)``."""
    return BlueAgent().diagnose(target_file_path, poe_evidence, failed_feedback)


def patch(
    target_repo_path: str,
    target_file_path: str,
    diagnosis: dict,
    reload_cmd: str | None = None,
) -> dict[str, Any]:
    """Module-level convenience wrapper around ``BlueAgent().patch(...)``."""
    return BlueAgent().patch(target_repo_path, target_file_path, diagnosis, reload_cmd)


__all__ = [
    "ABORTED_AGENT_ERROR",
    "AGENT_NAME",
    "BlueAgent",
    "BlueAgentError",
    "MAX_RETRIES",
    "NomadGladiator",
    "diagnose",
    "patch",
]
