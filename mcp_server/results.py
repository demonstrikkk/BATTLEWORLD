"""Standardized probe result schema and invariant validation.

The dictionary shape is compatible with ``agents.red_agent.RedAgent.record_result``
(status/evidence/canary/poe_verified conventions) while adding probe identity
fields and a strict distinction between verified PoE and all other outcomes.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

STATUS_POE_CAPTURED = "POE_CAPTURED"
STATUS_NOT_EXPLOITABLE = "NOT_EXPLOITABLE"
STATUS_INCONCLUSIVE = "INCONCLUSIVE"
STATUS_BLOCKED = "BLOCKED"
STATUS_FAILED = "FAILED"
STATUS_ERROR = "ERROR"
STATUS_TIMEOUT = "TIMEOUT"

ALLOWED_STATUSES = frozenset(
    {
        STATUS_POE_CAPTURED,
        STATUS_NOT_EXPLOITABLE,
        STATUS_INCONCLUSIVE,
        STATUS_BLOCKED,
        STATUS_FAILED,
        STATUS_ERROR,
        STATUS_TIMEOUT,
    }
)


class ResultValidationError(ValueError):
    """Raised when a probe result violates the standardized result contract."""


def build_probe_result(
    *,
    attack_id: str,
    vulnerability_id: str,
    fingerprint: str,
    phase: int,
    status: str,
    poe_verified: bool = False,
    canary: str | None = None,
    evidence: Mapping[str, Any] | None = None,
    message: str,
) -> dict[str, Any]:
    """Build and validate a standardized probe result dictionary."""
    result: dict[str, Any] = {
        "attack_id": attack_id,
        "vulnerability_id": vulnerability_id,
        "fingerprint": fingerprint,
        "phase": phase,
        "status": status,
        "poe_verified": bool(poe_verified),
        "canary": canary,
        "evidence": dict(evidence) if evidence is not None else {},
        "message": message,
    }
    validate_probe_result(result)
    return result


def validate_probe_result(result: Mapping[str, Any]) -> None:
    """Raise ResultValidationError if ``result`` violates result invariants."""
    if not isinstance(result, Mapping):
        raise ResultValidationError("probe result must be a mapping")

    required_keys = (
        "attack_id",
        "vulnerability_id",
        "fingerprint",
        "phase",
        "status",
        "poe_verified",
        "canary",
        "evidence",
        "message",
    )
    missing = [key for key in required_keys if key not in result]
    if missing:
        raise ResultValidationError(f"probe result missing keys: {', '.join(missing)}")

    for key in ("attack_id", "vulnerability_id", "fingerprint", "message"):
        if not isinstance(result[key], str) or not result[key].strip():
            raise ResultValidationError(f"{key} must be a non-empty string")

    phase = result["phase"]
    if isinstance(phase, bool) or not isinstance(phase, int) or phase not in (1, 2, 3, 4):
        raise ResultValidationError("phase must be an integer from 1 to 4")

    status = result["status"]
    if status not in ALLOWED_STATUSES:
        raise ResultValidationError(f"unknown probe status: {status!r}")

    poe_verified = result["poe_verified"]
    if not isinstance(poe_verified, bool):
        raise ResultValidationError("poe_verified must be a boolean")

    evidence = result["evidence"]
    if not isinstance(evidence, Mapping):
        raise ResultValidationError("evidence must be a mapping")

    canary = result["canary"]
    if canary is not None and not isinstance(canary, str):
        raise ResultValidationError("canary must be a string or None")

    if status == STATUS_POE_CAPTURED:
        if not poe_verified:
            raise ResultValidationError("POE_CAPTURED requires poe_verified=True")
        if not (isinstance(canary, str) and canary.strip()) and not evidence:
            raise ResultValidationError(
                "POE_CAPTURED requires a verified canary or non-empty evidence"
            )
    else:
        if poe_verified:
            raise ResultValidationError(
                f"{status} must not set poe_verified=True; only POE_CAPTURED is verified"
            )
        if canary is not None:
            raise ResultValidationError(
                f"{status} must not return a canary; canary is only for POE_CAPTURED"
            )


__all__ = [
    "ALLOWED_STATUSES",
    "ResultValidationError",
    "STATUS_BLOCKED",
    "STATUS_ERROR",
    "STATUS_FAILED",
    "STATUS_INCONCLUSIVE",
    "STATUS_NOT_EXPLOITABLE",
    "STATUS_POE_CAPTURED",
    "STATUS_TIMEOUT",
    "build_probe_result",
    "validate_probe_result",
]
