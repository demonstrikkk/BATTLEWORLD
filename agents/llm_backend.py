"""Future AGI Model Hub backend for Analyzer and Blue model calls.

Future AGI's AI Gateway requires a gateway virtual key (``sk-agentcc-*``) and
its own provider credentials. Platform keys (``FI_API_KEY`` / ``FI_SECRET_KEY``)
authenticate the Model Hub instead: prompts and evals run against the provider
keys configured under Settings -> AI Providers (for example a Groq BYOK key).

Set ``FI_MODEL`` (for example ``groq/openai/gpt-oss-120b``) to route Analyzer
and Blue calls through the Model Hub. Leaving it empty keeps the existing
OpenAI SDK path. This adapter only uses the Python standard library and creates
a short-lived prompt template per call, then deletes it.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from dotenv import load_dotenv

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASE_URL = "https://api.futureagi.com"
DEFAULT_MAX_TOKENS = 16384
DEFAULT_TIMEOUT_SECONDS = 30.0
RUN_TIMEOUT_SECONDS = 120.0
POLL_INTERVAL_SECONDS = 1.5
POLL_BACKOFF_FACTOR = 1.5
MAX_POLL_INTERVAL_SECONDS = 5.0
MAX_RATE_LIMIT_RETRIES = 2
DEFAULT_RATE_LIMIT_WAIT_SECONDS = 5.0
MAX_RATE_LIMIT_WAIT_SECONDS = 30.0

_TERMINAL_SUCCESS = {"completed", "success", "succeeded"}
_TERMINAL_FAILURE = {"failed", "error", "cancelled", "canceled"}
_TRANSIENT_HINTS = (
    "rate limit",
    "rate_limit",
    "429",
    "timeout",
    "timed out",
    "temporarily",
    "unavailable",
    "502",
    "503",
    "504",
)


class FutureAIModelError(RuntimeError):
    """Model Hub failure carrying an HTTP-like status for retry decisions."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


def _load_env() -> None:
    load_dotenv(PROJECT_ROOT / ".env", override=False)


def fi_model() -> str | None:
    """Return the configured ``FI_MODEL`` (Model Hub model id), if any."""
    _load_env()
    value = os.getenv("FI_MODEL", "").strip()
    return value or None


def resolve_model(default: str) -> str:
    """Return ``FI_MODEL`` when configured, otherwise the caller's default."""
    return fi_model() or default


def is_futureagi_model() -> bool:
    """True when calls should go through Future AGI Model Hub."""
    return fi_model() is not None


def _unwrap_result(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, Mapping):
        return {}
    result = payload.get("result")
    if isinstance(result, Mapping):
        return dict(result)
    return dict(payload)


def _retry_after_seconds(headers: Mapping[str, str] | None, body: str) -> float:
    """Extract a bounded wait from Retry-After or Future AGI's 429 detail."""
    raw: Any = None
    if headers:
        raw = headers.get("Retry-After") or headers.get("retry-after")
    delay: float | None = None
    if raw is not None:
        try:
            delay = float(str(raw).strip())
        except (TypeError, ValueError):
            delay = None
    if delay is None:
        match = re.search(
            r"(?:expected available in|retry in)\s+(\d+(?:\.\d+)?)\s*(?:seconds?|s)\b",
            body,
            flags=re.IGNORECASE,
        )
        if match:
            delay = float(match.group(1))
    if delay is None:
        delay = DEFAULT_RATE_LIMIT_WAIT_SECONDS
    return min(MAX_RATE_LIMIT_WAIT_SECONDS, max(0.0, delay))


def _request_json(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str],
    payload: Any = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    attempt = 0
    while True:
        req = urlrequest.Request(url, data=data, headers=dict(headers), method=method)
        try:
            with urlrequest.urlopen(req, timeout=timeout) as response:
                raw = response.read()
                status = int(getattr(response, "status", 200))
            break
        except urlerror.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                body = ""
            if exc.code == 429 and attempt < MAX_RATE_LIMIT_RETRIES:
                wait = _retry_after_seconds(getattr(exc, "headers", None), body)
                attempt += 1
                logger.warning(
                    "Future AGI rate limited (429); retrying in %.1fs (%d/%d)",
                    wait,
                    attempt,
                    MAX_RATE_LIMIT_RETRIES,
                )
                time.sleep(wait)
                continue
            raise FutureAIModelError(
                f"Future AGI API {method} failed ({exc.code}): {body[:500]}",
                status_code=exc.code,
            ) from exc
        except (urlerror.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise FutureAIModelError(
                f"Future AGI API request failed: {reason}", status_code=503
            ) from exc

    if not raw:
        return status, {}
    try:
        return status, json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FutureAIModelError(
            "Future AGI API returned a non-JSON response", status_code=502
        ) from exc


def _prompt_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for message in messages:
        if not isinstance(message, Mapping):
            continue
        role = str(message.get("role") or "user")
        content = message.get("content", "")
        if isinstance(content, str):
            parts: list[dict[str, str]] = [{"type": "text", "text": content}]
        elif isinstance(content, list):
            parts = []
            for part in content:
                if isinstance(part, Mapping):
                    if part.get("type") == "text" or "text" in part:
                        parts.append({"type": "text", "text": str(part.get("text", ""))})
                else:
                    parts.append({"type": "text", "text": str(part)})
            if not parts:
                parts = [{"type": "text", "text": ""}]
        else:
            parts = [{"type": "text", "text": str(content)}]
        normalized.append({"role": role, "content": parts})
    return normalized


def _extract_output(result: Mapping[str, Any]) -> str:
    execution = result.get("executions_result")
    if not isinstance(execution, Mapping):
        execution = {}
    output = execution.get("output")
    if isinstance(output, str):
        return output
    if isinstance(output, list):
        for item in output:
            if isinstance(item, str):
                return item
            if isinstance(item, Mapping):
                content = item.get("content")
                if isinstance(content, str):
                    return content
                return json.dumps(item, default=str, sort_keys=True)
        return ""
    if isinstance(output, Mapping):
        return json.dumps(output, default=str, sort_keys=True)
    return ""


def _failure_status(message: str) -> int:
    lowered = message.lower()
    if any(hint in lowered for hint in _TRANSIENT_HINTS):
        return 503
    return 400


def futureagi_chat_completion(
    messages: list[dict[str, Any]],
    *,
    model: str,
    temperature: float = 0.0,
    max_tokens: int = DEFAULT_MAX_TOKENS,
) -> str:
    """Run a chat completion through Future AGI Model Hub and return its text.

    Raises :class:`FutureAIModelError` on configuration, API, model-run, or
    empty-output failures so callers can apply their own abort/retry policy.
    """
    _load_env()
    api_key = os.getenv("FI_API_KEY", "").strip()
    secret_key = os.getenv("FI_SECRET_KEY", "").strip()
    if not api_key or not secret_key:
        raise FutureAIModelError(
            "FI_API_KEY and FI_SECRET_KEY are required when FI_MODEL is set",
            status_code=401,
        )
    if not model.strip():
        raise FutureAIModelError("FI_MODEL must name a Model Hub model", status_code=400)

    base_url = os.getenv("FI_BASE_URL", DEFAULT_BASE_URL).strip().rstrip("/")
    headers = {
        "X-Api-Key": api_key,
        "X-Secret-Key": secret_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    prompt_config = [
        {
            "messages": _prompt_messages(messages),
            "configuration": {
                "model": model,
                "temperature": temperature,
                "max_tokens": int(max_tokens),
                "top_p": 1,
                "frequency_penalty": 0,
                "presence_penalty": 0,
            },
            "placeholders": [],
        }
    ]
    name = f"red-blue-arena-{uuid.uuid4().hex[:16]}"
    create_url = f"{base_url}/model-hub/prompt-templates/create-draft/"
    _, created_payload = _request_json(
        "POST",
        create_url,
        headers=headers,
        payload={
            "name": name,
            "prompt_config": prompt_config,
            "variable_names": {},
            "evaluation_configs": [],
            "metadata": {},
            "placeholders": {},
        },
    )
    created = _unwrap_result(created_payload)
    template_id = str(created.get("id") or "").strip()
    template_version = str(created.get("template_version") or "v1").strip()
    if not template_id:
        raise FutureAIModelError(
            "Future AGI did not return a prompt template id", status_code=502
        )

    try:
        run_url = (
            f"{base_url}/model-hub/prompt-templates/"
            f"{urlparse.quote(template_id, safe='')}/run_template/"
        )
        _request_json(
            "POST",
            run_url,
            headers=headers,
            payload={
                "name": name,
                "prompt_config": prompt_config,
                "variable_names": {},
                "evaluation_configs": [],
                "is_run": True,
                "is_sdk": True,
            },
        )
        status_url = (
            f"{base_url}/model-hub/prompt-templates/"
            f"{urlparse.quote(template_id, safe='')}/get-run-status/"
            f"?{urlparse.urlencode({'template_version': template_version})}"
        )
        deadline = time.monotonic() + RUN_TIMEOUT_SECONDS
        poll_interval = POLL_INTERVAL_SECONDS
        while True:
            _, status_payload = _request_json("GET", status_url, headers=headers)
            result = _unwrap_result(status_payload)
            status = str(result.get("status") or "").strip().lower()
            if status in _TERMINAL_SUCCESS:
                output = _extract_output(result)
                if output.strip():
                    return output
                raise FutureAIModelError(
                    "Future AGI model returned an empty output", status_code=502
                )
            if status in _TERMINAL_FAILURE:
                message = str(
                    result.get("error_message") or _extract_output(result) or status
                ).strip()
                raise FutureAIModelError(
                    f"Future AGI model run failed: {message}",
                    status_code=_failure_status(message),
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FutureAIModelError(
                    "Future AGI model run timed out", status_code=504
                )
            time.sleep(min(poll_interval, remaining))
            poll_interval = min(
                MAX_POLL_INTERVAL_SECONDS, poll_interval * POLL_BACKOFF_FACTOR
            )
    finally:
        try:
            _request_json(
                "DELETE",
                f"{base_url}/model-hub/prompt-templates/"
                f"{urlparse.quote(template_id, safe='')}/",
                headers=headers,
            )
        except Exception:
            logger.debug("Could not delete temporary Future AGI prompt template", exc_info=True)


__all__ = [
    "FutureAIModelError",
    "fi_model",
    "futureagi_chat_completion",
    "is_futureagi_model",
    "resolve_model",
]
