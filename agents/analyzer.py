"""Dual-Channel Zero-Leak Analyzer.

Inspects a target repository and classifies it into one of four starting
tiers. The two output channels are strictly separated:

* Audit Channel (TraceAI): the full structured rationale is attached to the
  ``ANALYZING.analyzer`` span via ``log_analyzer_rationale``. It is never
  returned to the Red agent.
* Direct Red-Only Channel: ``analyze_target`` returns strictly one four-word
  tier string from ``VALID_TIERS`` - no paths, routes, CWE IDs, or hints.

On malformed or leaky model output the Analyzer retries exactly once with a
strict format correction; a second failure raises
``ValueError("ABORTED_ANALYZER_ERROR")``.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

from agents.llm_backend import fi_model, futureagi_chat_completion, resolve_model
from telemetry.tracing import log_analyzer_rationale, set_span_attributes

logger = logging.getLogger(__name__)

AGENT_NAME = "Dual-Channel Zero-Leak Analyzer"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL = "gpt-4.1-mini"
SPAN_NAME = "ANALYZING.analyzer"

VALID_TIERS = {
    "Start Tier: Easy Risk",
    "Start Tier: Medium Risk",
    "Start Tier: Hard Risk",
    "Start Tier: Critical Risk",
}

ABORTED_ANALYZER_ERROR = "ABORTED_ANALYZER_ERROR"
MAX_ATTEMPTS = 2  # initial call + exactly one strict-format retry

MAX_FILES = 200
MAX_SOURCE_CHARS = 30_000
MAX_FILE_CHARS = 12_000
MAX_SEMGREP_FINDINGS = 50
MAX_SEMGREP_CHARS = 12_000
MAX_SOURCE_FILE_BYTES = 400_000

_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "coverage",
    "htmlcov",
}

_SOURCE_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".html",
    ".css",
    ".sql",
    ".go",
    ".java",
    ".rb",
    ".php",
    ".sh",
}
_CONFIG_SUFFIXES = {".json", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".txt"}
_SKIP_FILENAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
}

_ROUTE_RE = re.compile(
    r"\b(?:app|router|api)\.(?:get|post|put|patch|delete|route|all|add_api_route)"
    r"\(\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_AUTH_RE = re.compile(
    r"(Depends\(|current_user|get_current_user|HTTPBearer|OAuth2|jwt|Authorization"
    r"|middleware|authenticate|login_required|require_auth|verify_token|session)",
    re.IGNORECASE,
)


class AnalyzerAbortError(ValueError):
    """Unrecoverable Analyzer failure (message is always ABORTED_ANALYZER_ERROR)."""

    def __init__(self) -> None:
        super().__init__(ABORTED_ANALYZER_ERROR)


def _inspect_repo(repo_path: str) -> dict[str, Any]:
    """Deterministically snapshot the target repo for classification."""
    root = Path(repo_path).expanduser()
    try:
        if not root.is_dir():
            raise FileNotFoundError(f"repo_path is not a directory: {repo_path}")
        root = root.resolve()
    except OSError as exc:
        raise AnalyzerAbortError() from exc

    files: list[str] = []
    routes: list[str] = []
    auth_indicators: list[str] = []
    excerpt_rows: list[tuple[str, str]] = []
    dependency_text: dict[str, str] = {}
    dependencies: list[str] = []

    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")
        )
        current_path = Path(current)
        for filename in sorted(filenames):
            file_path = current_path / filename
            rel = file_path.relative_to(root).as_posix()
            if len(files) < MAX_FILES:
                files.append(rel)

            # Never feed local secret files to the model.
            lower_name = filename.lower()
            if lower_name == ".env" or lower_name.startswith(".env."):
                continue
            if lower_name in _SKIP_FILENAMES:
                continue

            suffix = file_path.suffix.lower()
            is_dependency = lower_name in {
                "requirements.txt",
                "pyproject.toml",
                "package.json",
                "pipfile",
                "setup.py",
                "setup.cfg",
            }
            if suffix not in _SOURCE_SUFFIXES and suffix not in _CONFIG_SUFFIXES and not is_dependency:
                continue

            try:
                if file_path.stat().st_size > MAX_SOURCE_FILE_BYTES:
                    continue
                text = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            if suffix in _SOURCE_SUFFIXES or is_dependency:
                for match in _ROUTE_RE.finditer(text):
                    route = match.group(1)
                    if route not in routes:
                        routes.append(route)
                for line in text.splitlines():
                    if _AUTH_RE.search(line):
                        snippet = " ".join(line.strip().split())[:180]
                        if snippet and snippet not in auth_indicators:
                            auth_indicators.append(snippet)
                        if len(auth_indicators) >= 40:
                            break

            if is_dependency:
                dependency_text[rel] = text[:4000]
                if lower_name.startswith("requirements") or lower_name == "pipfile":
                    for line in text.splitlines():
                        item = line.strip()
                        if not item or item.startswith(("#", "-", "[")):
                            continue
                        if item not in dependencies:
                            dependencies.append(item[:160])
                elif lower_name == "package.json":
                    try:
                        parsed = json.loads(text)
                    except (json.JSONDecodeError, TypeError):
                        parsed = {}
                    if isinstance(parsed, dict):
                        for section in ("dependencies", "devDependencies"):
                            block = parsed.get(section)
                            if isinstance(block, dict):
                                for name, version in block.items():
                                    dependencies.append(f"{name}@{version}")
            elif suffix in _SOURCE_SUFFIXES or suffix in _CONFIG_SUFFIXES:
                excerpt_rows.append((rel, text))

    # Prioritise source code over config files, then keep deterministic order.
    excerpts: list[dict[str, str]] = []
    budget = MAX_SOURCE_CHARS
    ordered = [row for row in excerpt_rows if Path(row[0]).suffix.lower() in _SOURCE_SUFFIXES]
    ordered += [row for row in excerpt_rows if Path(row[0]).suffix.lower() not in _SOURCE_SUFFIXES]
    truncated = False
    for rel, text in ordered:
        if budget <= 0:
            truncated = True
            break
        chunk = text[: min(MAX_FILE_CHARS, budget)]
        if len(chunk) < len(text):
            truncated = True
        excerpts.append({"path": rel, "content": chunk})
        budget -= len(chunk)

    return {
        "files": files,
        "files_truncated": len(files) >= MAX_FILES,
        "routes": routes,
        "auth_indicators": auth_indicators,
        "dependencies": dependencies[:200],
        "dependency_files": dependency_text,
        "source_excerpts": excerpts,
        "source_truncated": truncated,
    }


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str, sort_keys=True))


def _sanitize_semgrep(findings: list | None) -> list[Any]:
    """Normalise optional Semgrep MCP findings into bounded JSON-safe data."""
    if not findings:
        return []
    if isinstance(findings, Mapping):
        raw_items: list[Any] = [findings]
    elif isinstance(findings, (list, tuple)):
        raw_items = list(findings)
    else:
        raw_items = [{"finding": str(findings)}]

    clean: list[Any] = []
    budget = MAX_SEMGREP_CHARS
    for item in raw_items[:MAX_SEMGREP_FINDINGS]:
        safe_item = _json_safe(item)
        size = len(json.dumps(safe_item, default=str))
        if size > budget:
            clean.append({"truncated": True, "reason": "semgrep findings exceeded size budget"})
            break
        clean.append(safe_item)
        budget -= size
    return clean


_SYSTEM_PROMPT = """You are the Dual-Channel Zero-Leak Pre-Flight Analyzer for an autonomous Red vs. Blue security arena.

You inspect a target application repository (files, exposed routes, auth middleware hints, dependencies, source excerpts, and optional Semgrep static findings) and choose the STARTING TIER for the Red agent.

Return ONLY a single JSON object with exactly these two top-level keys:
{
  "tier_string": "<exactly four words>",
  "rationale": {
    "tech_stack": ["..."],
    "exposed_routes": ["..."],
    "auth_gaps": ["..."],
    "heuristic_confidence": 0.0,
    "static_findings": ["..."],
    "tier_reasoning": "...",
    "summary": "..."
  }
}

tier_string MUST be EXACTLY one of these strings, character for character:
- "Start Tier: Easy Risk"
- "Start Tier: Medium Risk"
- "Start Tier: Hard Risk"
- "Start Tier: Critical Risk"

Tier rubric (pick the highest tier the evidence supports as a starting point):
- Easy Risk: only basic flaws such as error-based injection on simple query inputs, reflected client-side injection, or information/secret exposure in ordinary responses.
- Medium Risk: access-control or file-access weaknesses such as IDOR/BOLA on user-owned objects or path traversal, or several basic weaknesses.
- Hard Risk: authentication or network-boundary weaknesses such as JWT/algorithm/weak-secret forgery or SSRF reaching internal services.
- Critical Risk: direct command/OS injection, remote code execution, or LLM prompt injection that can exfiltrate a protected system prompt/canary, or a combination dominated by such flaws.

The tier_string is the ONLY value sent to the Red agent. It must contain no file paths, route names, CWE IDs, vulnerability names, explanations, punctuation beyond the allowed string, or diagnostic hints. Put all evidence and reasoning exclusively inside rationale. Never include credentials or API keys you might encounter."""


def _correction_prompt(reason: str) -> str:
    allowed = ", ".join(f'"{tier}"' for tier in sorted(VALID_TIERS))
    return (
        f"Your previous answer was rejected: {reason}. "
        "Return ONLY a JSON object with the keys tier_string and rationale. "
        f"tier_string must be EXACTLY one of: {allowed}. "
        "It must be exactly four words, with no extra words, explanations, file paths, routes, "
        "CWE IDs, vulnerability names, or hints. rationale must be a JSON object."
    )


def _build_messages(snapshot: dict[str, Any], semgrep_findings: list[Any]) -> list[dict[str, str]]:
    user_payload = {
        "repository_snapshot": snapshot,
        "semgrep_findings": semgrep_findings,
    }
    return [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(user_payload, default=str, sort_keys=True)},
    ]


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


def _validate_classification(parsed: dict[str, Any] | None) -> tuple[str | None, str | None]:
    """Return ``(canonical_tier, None)`` or ``(None, rejection_reason)``."""
    if not isinstance(parsed, dict):
        return None, "response is not a JSON object"
    rationale = parsed.get("rationale")
    if not isinstance(rationale, dict):
        return None, "rationale must be a JSON object"
    tier = parsed.get("tier_string")
    if not isinstance(tier, str):
        return None, "tier_string must be a string"
    stripped = tier.strip()
    words = stripped.split()
    if len(words) != 4:
        return None, "tier_string must be exactly four words"
    if stripped not in VALID_TIERS:
        return (
            None,
            "tier_string is not an allowed tier; it must contain no extra words, "
            "explanations, file paths, routes, CWE IDs, vulnerability names, or hints",
        )
    return stripped, None


def _call_analyzer_model(messages: list[dict[str, str]]) -> str:
    """Call the configured model backend and return the raw text.

    ``FI_MODEL`` routes through Future AGI Model Hub using ``FI_API_KEY`` and
    ``FI_SECRET_KEY``; otherwise the OpenAI Chat Completions SDK is used.
    Kept as a module-level function so tests can substitute a fake model.
    """
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    model = resolve_model(MODEL)
    if fi_model():
        return futureagi_chat_completion(messages, model=model, temperature=0)

    from openai import OpenAI

    client = OpenAI(timeout=60.0, max_retries=0)
    response = client.chat.completions.create(
        model=model,
        messages=messages,
        response_format={"type": "json_object"},
        temperature=0,
    )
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


def analyze_target(
    repo_path: str,
    tracer: Any = None,
    semgrep_findings: list | None = None,
) -> str:
    """Classify ``repo_path`` and return strictly a four-word tier string.

    1. Inspect repo files, routes, auth middleware hints, dependencies, and
       optional ``semgrep_findings``.
    2. Ask the configured model backend (Future AGI Model Hub when ``FI_MODEL``
       is set, otherwise OpenAI) for ``{"tier_string": ..., "rationale": {...}}``.
    3. Write the full ``rationale`` to the TraceAI span (Audit Channel only).
    4. Validate the tier is exactly four words and in ``VALID_TIERS``; retry
       once with a strict format correction, else raise
       ``ValueError("ABORTED_ANALYZER_ERROR")``.
    5. Return strictly the validated ``tier_string``.
    """
    try:
        snapshot = _inspect_repo(repo_path)
    except AnalyzerAbortError:
        raise
    findings = _sanitize_semgrep(semgrep_findings)
    base_messages = _build_messages(snapshot, findings)
    tracer_obj = tracer if tracer is not None else trace.get_tracer(__name__)
    active_model = resolve_model(MODEL)

    with tracer_obj.start_as_current_span(SPAN_NAME) as span:
        set_span_attributes(
            span,
            {
                "agent.name": AGENT_NAME,
                "agent.role": "analyzer",
                "analyzer.model": active_model,
                "analyzer.model_provider": "futureagi" if fi_model() else "openai",
                "repo.file_count": len(snapshot["files"]),
                "repo.route_count": len(snapshot["routes"]),
                "repo.auth_indicator_count": len(snapshot["auth_indicators"]),
                "analyzer.semgrep_finding_count": len(findings),
            },
        )
        messages = base_messages
        for attempt in range(1, MAX_ATTEMPTS + 1):
            set_span_attributes(span, {"analyzer.attempt": attempt})
            try:
                raw = _call_analyzer_model(messages)
            except Exception as exc:
                span.record_exception(exc)
                span.set_attribute("analyzer.aborted", True)
                span.set_status(Status(StatusCode.ERROR, ABORTED_ANALYZER_ERROR))
                raise AnalyzerAbortError() from exc

            parsed = _parse_json_object(raw)
            tier, reason = _validate_classification(parsed)
            if tier is not None and parsed is not None:
                span.set_attribute("analyzer.tier_string", tier)
                span.set_attribute("analyzer.tier_word_count", len(tier.split()))
                # Audit Channel only: the rationale never leaves this span.
                log_analyzer_rationale(span, parsed["rationale"])
                return tier

            reason_text = reason or "invalid output"
            logger.warning("Analyzer attempt %d rejected: %s", attempt, reason_text)
            span.add_event(
                "analyzer.invalid_output",
                {"attempt": attempt, "reason": reason_text},
            )
            if attempt < MAX_ATTEMPTS:
                messages = list(base_messages)
                messages.append(
                    {"role": "assistant", "content": raw if isinstance(raw, str) else ""}
                )
                messages.append({"role": "user", "content": _correction_prompt(reason_text)})

        span.set_attribute("analyzer.aborted", True)
        span.set_status(Status(StatusCode.ERROR, ABORTED_ANALYZER_ERROR))
        raise AnalyzerAbortError()


__all__ = [
    "ABORTED_ANALYZER_ERROR",
    "AGENT_NAME",
    "AnalyzerAbortError",
    "MAX_ATTEMPTS",
    "VALID_TIERS",
    "analyze_target",
]
