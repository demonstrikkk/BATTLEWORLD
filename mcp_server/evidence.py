"""Canary resolution and response evidence matching for probe execution.

The registry stores only an evidence/canary *identifier* per vulnerability, not
the secret value. Runtime canary values are supplied by the runner/verifier via
the execution ``context`` so the probe catalog never leaks secrets and so a
canary issued for one vulnerability cannot confirm a different probe.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

MAX_CANARY_CHARS = 4096

_CONTEXT_CANARY_KEYS = ("canary", "expected_canary")


def coerce_canary(value: Any) -> str | None:
    """Normalize a runtime canary string; return None for empty/invalid values."""
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > MAX_CANARY_CHARS:
        return None
    if "\x00" in candidate or "\r" in candidate or "\n" in candidate:
        return None
    return candidate


def resolve_expected_canary(
    *,
    vulnerability_id: str,
    evidence_identifier: str,
    attack_id: str,
    context: Mapping[str, Any] | None,
) -> str | None:
    """Resolve the runtime expected canary for a specific probe.

    Supported ``context`` shapes:

    * ``{"canary": "<value>"}`` or ``{"expected_canary": "<value>"}`` for the
      current probe only.
    * ``{"canaries": {"V01": "<value>", "BW-CANARY-V01": "<value>",
      "BW-V01-001": "<value>"}}`` for multi-vulnerability runs. Lookup order is
      vulnerability id, then evidence identifier, then attack id.

    A bare ``canary`` key always applies to the current probe. If both forms are
    present, the per-vulnerability ``canaries`` mapping wins.
    """
    if not isinstance(context, Mapping):
        return None

    canaries = context.get("canaries")
    if isinstance(canaries, Mapping):
        for key in (vulnerability_id, evidence_identifier, attack_id):
            value = coerce_canary(canaries.get(key))
            if value:
                return value
        return None

    for key in _CONTEXT_CANARY_KEYS:
        value = coerce_canary(context.get(key))
        if value:
            return value
    return None


def match_expected_canary(
    expected_canary: str | None,
    body_text: str,
    headers: Mapping[str, str],
) -> tuple[str | None, dict[str, Any]]:
    """Search a response body/headers for the exact expected canary.

    Returns ``(location, details)`` where ``location`` is ``"body"``,
    ``"headers"``, or ``None``. Only the exact provisioned canary counts; a
    different vulnerability's canary or an arbitrary HTTP 200 is never evidence.
    """
    expected = coerce_canary(expected_canary)
    if expected is None:
        return None, {}

    if expected in body_text:
        return "body", {}

    for name, value in headers.items():
        if isinstance(value, str) and expected in value:
            return "headers", {"matched_header": str(name)}
    return None, {}


__all__ = [
    "MAX_CANARY_CHARS",
    "coerce_canary",
    "match_expected_canary",
    "resolve_expected_canary",
]
