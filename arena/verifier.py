"""Dual-gate verification adapters for the BATTLEWORLD Arena.

The repository does not contain the originally planned Rii verifier. Rather
than pretending a patch passed, this module defines a narrow, injectable
verification interface:

* Gate 1 (security) replays the exact verified probe through the single MCP
  execution engine. A pass requires the expected canary to be absent; transport
  errors and inconclusive probe results never count as passes.
* Gate 2 (functional regression) delegates to a separately configured
  ``FunctionalVerifier``. When no real functional verifier is configured, the
  built-in adapter returns ``INCONCLUSIVE`` so patches are never accepted by
  accident.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from mcp_server.results import (
    STATUS_BLOCKED,
    STATUS_ERROR,
    STATUS_FAILED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_EXPLOITABLE,
    STATUS_POE_CAPTURED,
    STATUS_TIMEOUT,
)

GATE_PENDING = "PENDING"
GATE_RUNNING = "RUNNING"
GATE_PASSED = "PASSED"
GATE_FAILED = "FAILED"
GATE_INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True, slots=True)
class GateResult:
    status: str
    detail: str


@dataclass(frozen=True, slots=True)
class VerificationResult:
    security: GateResult
    functional: GateResult

    @property
    def accepted(self) -> bool:
        return self.security.status == GATE_PASSED and self.functional.status == GATE_PASSED


@runtime_checkable
class FunctionalVerifier(Protocol):
    """Contract for the legitimate-behavior regression verifier."""

    def verify(
        self,
        *,
        repo_path: Path,
        vulnerability_id: str,
        attack_id: str,
        patch_diff: str,
    ) -> GateResult:
        ...


class UnavailableFunctionalVerifier:
    """Honest Gate 2 adapter used when no real regression verifier is available."""

    def verify(
        self,
        *,
        repo_path: Path,
        vulnerability_id: str,
        attack_id: str,
        patch_diff: str,
    ) -> GateResult:
        del repo_path, attack_id, patch_diff
        return GateResult(
            GATE_INCONCLUSIVE,
            (
                f"No deployed functional verifier is configured for {vulnerability_id}. "
                "Gate 2 cannot be treated as passed; the patch is not accepted."
            ),
        )


class DualGateVerifier:
    """Runs Gate 1 security replay through MCP and Gate 2 through an adapter."""

    def __init__(
        self,
        *,
        mcp_client: Any,
        functional_verifier: FunctionalVerifier | None = None,
    ) -> None:
        if mcp_client is None:
            raise ValueError("mcp_client is required for Gate 1 replay")
        self._mcp = mcp_client
        self._functional = functional_verifier or UnavailableFunctionalVerifier()

    def verify_security(self, attack_id: str) -> GateResult:
        if not isinstance(attack_id, str) or not attack_id.strip():
            return GateResult(GATE_INCONCLUSIVE, "Gate 1 requires a registered attack_id.")
        try:
            result = self._mcp.execute_probe(attack_id.strip())
        except Exception as exc:
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 1 replay could not execute through MCP: {type(exc).__name__}: {exc}",
            )
        if not isinstance(result, dict):
            return GateResult(GATE_INCONCLUSIVE, "Gate 1 replay returned an invalid probe result.")

        status = str(result.get("status") or "").strip().upper()
        if status == STATUS_POE_CAPTURED or result.get("poe_verified") is True:
            return GateResult(
                GATE_FAILED,
                f"Gate 1 failed: the original exploit still produced a verified canary ({attack_id}).",
            )
        if status in {STATUS_NOT_EXPLOITABLE, STATUS_BLOCKED}:
            return GateResult(
                GATE_PASSED,
                f"Gate 1 passed: exploit replay {attack_id} returned {status} without canary evidence.",
            )
        if status in {STATUS_INCONCLUSIVE, STATUS_ERROR, STATUS_TIMEOUT, STATUS_FAILED}:
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 1 was inconclusive for {attack_id}: target returned {status or 'UNKNOWN'}.",
            )
        return GateResult(
            GATE_INCONCLUSIVE,
            f"Gate 1 could not confirm remediation for {attack_id} (status {status or 'UNKNOWN'}).",
        )

    def verify_functional(
        self,
        *,
        repo_path: Path,
        vulnerability_id: str,
        attack_id: str,
        patch_diff: str,
    ) -> GateResult:
        try:
            result = self._functional.verify(
                repo_path=repo_path,
                vulnerability_id=vulnerability_id,
                attack_id=attack_id,
                patch_diff=patch_diff,
            )
        except Exception as exc:
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 2 functional verifier failed to run: {type(exc).__name__}: {exc}",
            )
        if not isinstance(result, GateResult):
            return GateResult(GATE_INCONCLUSIVE, "Gate 2 verifier returned an invalid result.")
        if result.status not in {
            GATE_PASSED,
            GATE_FAILED,
            GATE_INCONCLUSIVE,
        }:
            return GateResult(GATE_INCONCLUSIVE, "Gate 2 verifier returned an unknown status.")
        if not isinstance(result.detail, str) or not result.detail.strip():
            return GateResult(result.status, "Gate 2 verifier returned no detail.")
        return result

    def verify(
        self,
        *,
        repo_path: Path,
        vulnerability_id: str,
        attack_id: str,
        patch_diff: str,
    ) -> VerificationResult:
        return VerificationResult(
            security=self.verify_security(attack_id),
            functional=self.verify_functional(
                repo_path=repo_path,
                vulnerability_id=vulnerability_id,
                attack_id=attack_id,
                patch_diff=patch_diff,
            ),
        )


__all__ = [
    "DualGateVerifier",
    "FunctionalVerifier",
    "GATE_FAILED",
    "GATE_INCONCLUSIVE",
    "GATE_PASSED",
    "GATE_PENDING",
    "GATE_RUNNING",
    "GateResult",
    "UnavailableFunctionalVerifier",
    "VerificationResult",
]
