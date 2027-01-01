"""Arena Runner: analyzer tier -> Red/MCP -> Blue -> dual-gate verification.

The runner is deterministic about its safety invariants:

* Only the Analyzer's validated four-word tier reaches the Red agent.
* Red executes exclusively through the injected MCP client (the single probe
  execution engine).
* HP starts at 100 and only verified PoE results deal damage, at most once per
  canonical fingerprint, and never below zero.
* The strike counter tracks consecutive failed patch attempts for the active
  vulnerability and resets only when a patch is accepted.
* After every five consecutive failed attempts for one fingerprint the runner
  blocks for a real human approval decision.
* A patch is accepted only when Gate 1 (canary no longer returned) and Gate 2
  (functional regression) both pass. Inconclusive is never accepted.
* Every transition is checkpointed without raw canary values or credentials.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import subprocess
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping

from agents.red_agent import (
    PHASE_HP_DAMAGE,
    PHASE_TIERS,
    RedAgent,
    phase_for_tier,
)
from arena.checkpoint import CheckpointStore
from arena.verifier import (
    GATE_FAILED,
    GATE_INCONCLUSIVE,
    GATE_PASSED,
    GATE_RUNNING,
    GateResult,
)
from telemetry.tracing import fsm_span, set_span_attributes

logger = logging.getLogger(__name__)

DEFAULT_MAX_STRIKES = 5
DEFAULT_MAX_PATCH_ATTEMPTS = 25
DEFAULT_APPROVAL_TIMEOUT_SECONDS = 900.0
APPROVAL_TIMEOUT_ENV = "BATTLEWORLD_APPROVAL_TIMEOUT_SECONDS"
_MAX_FEEDBACK_ITEMS = 20
_MAX_FEEDBACK_DIFF_CHARS = 8_000
_MAX_TARGET_FILE_BYTES = 2_000_000
_SOURCE_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".rb",
    ".php",
}
_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "tests",
    "test",
}


class RunnerState(str, Enum):
    INITIALIZING = "INITIALIZING"
    PROJECT_ANALYSIS = "PROJECT_ANALYSIS"
    READY = "READY"
    RED_ANALYZING = "RED_ANALYZING"
    RED_ATTACKING = "RED_ATTACKING"
    POE_CAPTURED = "POE_CAPTURED"
    BLUE_DIAGNOSING = "BLUE_DIAGNOSING"
    BLUE_PATCHING = "BLUE_PATCHING"
    SECURITY_VERIFICATION = "SECURITY_VERIFICATION"
    FUNCTIONAL_VERIFICATION = "FUNCTIONAL_VERIFICATION"
    PATCH_ACCEPTED = "PATCH_ACCEPTED"
    PATCH_REJECTED = "PATCH_REJECTED"
    HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class RunnerError(RuntimeError):
    """Unrecoverable Arena Runner error."""


class _OperatorRejected(RuntimeError):
    pass


class _AttemptsExhausted(RuntimeError):
    pass


@dataclass
class _PendingApproval:
    event: threading.Event
    decision: str | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _approval_timeout() -> float:
    raw = os.getenv(APPROVAL_TIMEOUT_ENV)
    if raw is None or not raw.strip():
        return DEFAULT_APPROVAL_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{APPROVAL_TIMEOUT_ENV} must be numeric") from exc
    if value <= 0 or value > 86_400:
        raise ValueError(f"{APPROVAL_TIMEOUT_ENV} must be within (0, 86400]")
    return value


def _normalize_endpoint(endpoint: str) -> str:
    import re

    normalized = re.sub(r"\{[^/{}]+\}", "{}", endpoint.strip())
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    normalized = re.sub(r"/+", "/", normalized)
    if len(normalized) > 1:
        normalized = normalized.rstrip("/")
    return normalized.lower()


def resolve_target_file(repo_path: Path, endpoint: str) -> Path | None:
    """Locate the source file that declares ``endpoint`` in the project repo."""
    import re

    target = _normalize_endpoint(endpoint)
    router_re = re.compile(r"\b(\w+)\s*=\s*APIRouter\s*\(([^)]*)\)", re.DOTALL)
    prefix_re = re.compile(r"\bprefix\s*=\s*[\"']([^\"']*)[\"']")
    root = Path(repo_path).resolve()
    candidates: list[Path] = []
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            directory
            for directory in dirnames
            if directory not in _SKIP_DIRS and not directory.startswith(".")
        )
        current_path = Path(current)
        for filename in sorted(filenames):
            path = current_path / filename
            if path.suffix.lower() not in _SOURCE_SUFFIXES:
                continue
            try:
                if path.stat().st_size > _MAX_TARGET_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            prefixes: dict[str, str] = {}
            for router_match in router_re.finditer(text):
                prefix_match = prefix_re.search(router_match.group(2))
                prefixes[router_match.group(1).lower()] = (
                    prefix_match.group(1).strip() if prefix_match else ""
                )
            receivers = sorted({"app", "router", "api"} | set(prefixes.keys()), key=len, reverse=True)
            receiver_pattern = "|".join(re.escape(name) for name in receivers)
            decorator_re = re.compile(
                rf"\b({receiver_pattern})\.(?:get|post|put|patch|delete|route|all|add_api_route)"
                r"\(\s*[\"']([^\"']*)[\"']",
                re.IGNORECASE,
            )
            for match in decorator_re.finditer(text):
                prefix = prefixes.get(match.group(1).lower(), "")
                route_path = match.group(2)
                combined = (
                    f"{prefix.rstrip('/')}/{route_path.lstrip('/')}"
                    if prefix
                    else route_path
                )
                if _normalize_endpoint(combined) == target:
                    candidates.append(path)
                    break
    if not candidates:
        return None
    # Prefer files under an obvious route/app directory, then deterministic path order.
    candidates.sort(
        key=lambda item: (
            0 if ("/routes/" in item.as_posix() or "/app/" in item.as_posix()) else 1,
            item.as_posix(),
        )
    )
    return candidates[0]


def _deep_copy_json(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str, sort_keys=True))


class ArenaRunner:
    """Runs one live battle over an isolated submitted project workspace."""

    def __init__(
        self,
        *,
        project_id: str,
        project_name: str,
        repo_path: str | Path,
        starting_tier: str,
        mcp_client: Any,
        blue_agent: Any,
        verifier: Any,
        checkpoint_store: CheckpointStore,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        tracer: Any = None,
        battle_id: str | None = None,
        max_strikes: int = DEFAULT_MAX_STRIKES,
        max_patch_attempts: int = DEFAULT_MAX_PATCH_ATTEMPTS,
        approval_timeout_seconds: float | None = None,
        target_file_resolver: Callable[[Path, str], Path | None] | None = None,
    ) -> None:
        phase_for_tier(starting_tier)  # validates canonical tier early
        if max_strikes <= 0:
            raise ValueError("max_strikes must be positive")
        if max_patch_attempts <= 0:
            raise ValueError("max_patch_attempts must be positive")
        self.project_id = project_id
        self.project_name = project_name.strip() or project_id
        self.repo_path = Path(repo_path).expanduser().resolve()
        if not self.repo_path.is_dir():
            raise ValueError("repo_path must be an existing directory")
        self.starting_tier = starting_tier.strip()
        self.starting_phase = phase_for_tier(self.starting_tier)
        self.mcp = mcp_client
        self.blue = blue_agent
        self.verifier = verifier
        self.checkpoint_store = checkpoint_store
        self.on_event = on_event
        self.tracer = tracer
        self.battle_id = battle_id or f"BW-{secrets.token_hex(4).upper()}"
        self.max_strikes = int(max_strikes)
        self.max_patch_attempts = int(max_patch_attempts)
        self.approval_timeout_seconds = (
            float(approval_timeout_seconds)
            if approval_timeout_seconds is not None
            else _approval_timeout()
        )
        if self.approval_timeout_seconds <= 0:
            raise ValueError("approval_timeout_seconds must be positive")
        self._target_file_resolver = target_file_resolver or resolve_target_file

        self._approval_lock = threading.Lock()
        self._pending_approvals: dict[str, _PendingApproval] = {}
        self._approval_sequence = 0
        self._patch_sequence = 0
        self._last_announced_phase: int | None = None
        self._event_sequence = 0
        self._events: list[dict[str, Any]] = []
        self._red: RedAgent | None = None

        now = _utc_now()
        self.started_at = now
        self.finished_at: str | None = None
        self.blue_hp = 100
        self.phase = self.starting_phase
        self.phase_reached = self.starting_phase
        self.strikes = 0
        self.max_strike_chain = 0
        self.next_approval_at = self.max_strikes
        self.exploits_landed = 0
        self.patches_accepted = 0
        self.status = "ACTIVE"
        self.runner_state = RunnerState.INITIALIZING
        self.current_fingerprint: str | None = None
        self.current_vulnerability_id: str | None = None
        self.current_attack_id: str | None = None
        self.completed_probes: list[str] = []
        self.damaged_fingerprints: list[str] = []
        self.vulnerabilities_engaged: list[str] = []
        self.patches: list[dict[str, Any]] = []
        self.approvals: list[dict[str, Any]] = []
        self.gate_results: list[dict[str, Any]] = []
        self.evidence_refs: list[dict[str, Any]] = []
        self.error: str | None = None
        self.result: dict[str, Any] | None = None

    # --------------------------------------------------------------- public
    @property
    def battle_status(self) -> str:
        return self.status

    def snapshot(self) -> dict[str, Any]:
        return {
            "battle_id": self.battle_id,
            "project_id": self.project_id,
            "project_name": self.project_name,
            "command": self.project_name,
            "scenario": "full-audit",
            "tier": self.starting_tier,
            "status": self.status,
            "runner_state": self.runner_state.value,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "blue_hp": self.blue_hp,
            "phase": self.phase,
            "phase_reached": self.phase_reached,
            "strikes": self.strikes,
            "max_strike_chain": self.max_strike_chain,
            "current_fingerprint": self.current_fingerprint,
            "current_vulnerability_id": self.current_vulnerability_id,
            "current_attack_id": self.current_attack_id,
            "exploits_landed": self.exploits_landed,
            "patches_accepted": self.patches_accepted,
            "completed_probes": list(self.completed_probes),
            "vulnerabilities_engaged": list(self.vulnerabilities_engaged),
            "patches": _deep_copy_json(self.patches),
            "approvals": _deep_copy_json(self.approvals),
            "gate_results": _deep_copy_json(self.gate_results),
            "evidence_refs": _deep_copy_json(self.evidence_refs),
            "error": self.error,
            "result": _deep_copy_json(self.result) if self.result is not None else None,
        }

    def events(self) -> list[dict[str, Any]]:
        return _deep_copy_json(self._events)

    def resolve_approval(self, approval_id: str, decision: str) -> bool:
        if decision not in {"approved", "rejected"}:
            raise ValueError("decision must be 'approved' or 'rejected'")
        with self._approval_lock:
            pending = self._pending_approvals.get(approval_id)
            if pending is None or pending.event.is_set():
                return False
            pending.decision = decision
            pending.event.set()
            return True

    def run(self) -> dict[str, Any]:
        self._checkpoint()
        self._emit(
            "battle_started",
            battleId=self.battle_id,
            command=self.project_name,
            scenario="full-audit",
            tier=self.starting_tier,
            projectId=self.project_id,
            projectName=self.project_name,
        )
        try:
            with fsm_span(
                self.tracer,
                "ARENA_RUNNER",
                {
                    "global_hp": self.blue_hp,
                    "strike_count": self.strikes,
                    "fingerprint": "",
                    "project_id": self.project_id,
                    "starting_tier": self.starting_tier,
                },
            ) as span:
                self._set_state(RunnerState.PROJECT_ANALYSIS)
                # The Analyzer already ran during project intake; re-validate the
                # canonical tier here so only the four-word value reaches Red.
                phase_for_tier(self.starting_tier)
                self._set_state(RunnerState.READY)
                self._red = RedAgent(self.mcp, self.starting_tier, tracer=self.tracer)
                self._run_battle_loop(span)
            if self.result is None:
                raise RunnerError("Arena runner ended without producing a battle result")
            return self.snapshot()
        except _OperatorRejected as exc:
            self._finish(
                "DEFEAT",
                f"Human operator stopped further patch attempts: {exc}",
            )
            return self.snapshot()
        except _AttemptsExhausted as exc:
            self._finish(
                "DEFEAT",
                f"Blue could not remediate {self.current_vulnerability_id or 'the active target'}: {exc}",
            )
            return self.snapshot()
        except Exception as exc:  # pragma: no cover - exercised through integration paths
            self.error = f"{type(exc).__name__}: {exc}"
            self.runner_state = RunnerState.FAILED
            logger.exception("Arena runner failed for battle %s", self.battle_id)
            self._emit(
                "simulation_error",
                message=f"LIVE ARENA ERROR — {self.error}",
            )
            self._checkpoint()
            return self.snapshot()

    # ------------------------------------------------------------- internals
    def _set_state(self, state: RunnerState) -> None:
        self.runner_state = state
        self._checkpoint()

    def _emit(self, event_type: str, **fields: Any) -> None:
        self._event_sequence += 1
        event: dict[str, Any] = {
            "type": event_type,
            "at": _utc_now(),
            "sequence": self._event_sequence,
            **fields,
        }
        self._events.append(event)
        self._checkpoint()
        if self.on_event is not None:
            self.on_event(_deep_copy_json(event))

    def _checkpoint(self) -> None:
        self.checkpoint_store.save(self.battle_id, self.snapshot())

    def _run_battle_loop(self, span: Any) -> None:
        assert self._red is not None
        while self.blue_hp > 0:
            if self.phase > 4:
                break
            self._set_state(RunnerState.RED_ANALYZING)
            probe = self._red.select_next_probe(self.phase, locked_fp=None)
            if probe is None:
                if self.phase < 4:
                    self.phase += 1
                    continue
                break

            if self.phase != self._last_announced_phase:
                self._last_announced_phase = self.phase
                self._emit(
                    "phase_changed",
                    phase=self.phase,
                    message=(
                        f"PHASE {self.phase} // {PHASE_TIERS[self.phase].replace('Start Tier: ', '')} "
                        f"— verified exploits strike for {PHASE_HP_DAMAGE[self.phase]} HP."
                    ),
                )
            self.phase_reached = max(self.phase_reached, self.phase)
            self.current_fingerprint = str(probe["fingerprint"])
            self.current_attack_id = str(probe["attack_id"])
            self.current_vulnerability_id = str(
                probe.get("vulnerability_id")
                or self._vulnerability_id_from_attack(probe["attack_id"])
            )
            self._emit(
                "vulnerability_started",
                vulnerabilityId=self.current_vulnerability_id,
                message=(
                    f"TARGET ACQUIRED — {self.current_vulnerability_id} {probe.get('cwe_class', '')} "
                    f"at {probe.get('endpoint', '')} [{probe['attack_id']}]."
                ),
            )
            self._emit(
                "red_status",
                status="ANALYZING",
                message=f"EMPEROR DOOM is mapping {probe.get('endpoint')} for probe {probe['attack_id']}.",
            )
            self._set_state(RunnerState.RED_ATTACKING)
            self._emit(
                "red_status",
                status="ATTACKING",
                message=f"Crimson strike launched with registered probe {probe['attack_id']}.",
            )
            result = self.mcp.execute_probe(probe["attack_id"])
            outcome = self._red.record_result(result)
            if outcome["outcome"] == "EXPLOITABLE":
                self._handle_exploit(probe, result, outcome, span)
                if self.result is not None:
                    return
            else:
                self._emit(
                    "red_status",
                    status="ATTACK_BLOCKED",
                    message=str(outcome.get("message") or "No verified Proof-of-Exploit canary returned."),
                )
                self._emit(
                    "attack_blocked",
                    vulnerabilityId=self.current_vulnerability_id,
                    message=(
                        f"ATTACK BLOCKED — {probe['attack_id']} returned no verifiable canary "
                        f"({outcome.get('outcome')})."
                    ),
                )
                self._record_completed(self.current_fingerprint)
                self.current_fingerprint = None
                self.current_attack_id = None
                self.current_vulnerability_id = None
                self._checkpoint()

        if self.blue_hp <= 0:
            self._finish(
                "DEFEAT",
                (
                    f"EMPEROR DOOM depleted Blue integrity at "
                    f"{self.current_vulnerability_id or 'the active target'} after "
                    f"{self.exploits_landed} verified exploits."
                ),
            )
        else:
            self._finish(
                "VICTORY",
                (
                    f"NOMAD GLADIATOR held the line with {self.blue_hp} HP remaining. "
                    f"{self.patches_accepted} patches accepted across "
                    f"{len(self.vulnerabilities_engaged)} engagements."
                ),
            )

    @staticmethod
    def _vulnerability_id_from_attack(attack_id: str) -> str:
        # Attack ids are registered as BW-V01-001 etc. This fallback is only for
        # simplified injected fakes that omit the catalog's vulnerability_id.
        parts = str(attack_id).split("-")
        if len(parts) >= 2 and parts[0] == "BW" and parts[1].startswith("V"):
            return parts[1]
        return str(attack_id)

    def _record_completed(self, fingerprint: str | None) -> None:
        if fingerprint and fingerprint not in self.completed_probes:
            self.completed_probes.append(fingerprint)

    def _handle_exploit(
        self,
        probe: Mapping[str, Any],
        raw_result: Mapping[str, Any],
        outcome: Mapping[str, Any],
        span: Any,
    ) -> None:
        assert self._red is not None
        fingerprint = str(outcome.get("fingerprint") or probe["fingerprint"])
        phase = int(outcome.get("phase") or probe["phase"])
        self.current_fingerprint = fingerprint
        self.phase_reached = max(self.phase_reached, phase)
        poe = outcome.get("poe") if isinstance(outcome.get("poe"), Mapping) else {}
        evidence_identifier = str(
            probe.get("evidence_identifier")
            or (raw_result.get("evidence") or {}).get("evidence_identifier")
            or fingerprint
        )
        raw_evidence = raw_result.get("evidence")
        http_status = 200
        if isinstance(raw_evidence, Mapping):
            value = raw_evidence.get("http_status")
            if isinstance(value, int):
                http_status = value
        elif isinstance(poe.get("evidence"), Mapping) and isinstance(
            poe["evidence"].get("http_status"), int
        ):
            http_status = int(poe["evidence"]["http_status"])

        hp_damage = 0
        if fingerprint not in self.damaged_fingerprints:
            hp_damage = PHASE_HP_DAMAGE.get(phase, 0)
            self.damaged_fingerprints.append(fingerprint)
            self.blue_hp = max(0, self.blue_hp - hp_damage)
            self.exploits_landed += 1
        self._record_completed(fingerprint)
        self.evidence_refs.append(
            {
                "evidence_identifier": evidence_identifier,
                "attack_id": str(probe.get("attack_id")),
                "fingerprint": fingerprint,
                "vulnerability_id": self.current_vulnerability_id,
            }
        )
        if self.current_vulnerability_id not in self.vulnerabilities_engaged:
            self.vulnerabilities_engaged.append(str(self.current_vulnerability_id))

        endpoint = f"{probe.get('method', '')} {probe.get('endpoint', '')}".strip()
        redacted_evidence = {
            "identifier": evidence_identifier,
            "canary": "[REDACTED]",
            "httpStatus": http_status,
            "endpoint": endpoint,
            "payload": f"controlled probe {probe.get('attack_id')}",
        }
        set_span_attributes(
            span,
            {
                "global_hp": self.blue_hp,
                "fingerprint": fingerprint,
                "probe_attack_id": str(probe.get("attack_id")),
            },
        )
        self._emit(
            "exploit",
            vulnerabilityId=self.current_vulnerability_id,
            evidence=redacted_evidence,
            hpDamage=hp_damage,
            blueHpAfter=self.blue_hp,
            strikes=self.strikes,
            message=(
                f"Proof-of-Exploit verified for {evidence_identifier} at {endpoint}. "
                f"Blue integrity -{hp_damage} HP (global {self.blue_hp}/100)."
            ),
        )
        self._set_state(RunnerState.POE_CAPTURED)
        if self.blue_hp <= 0:
            self._checkpoint()
            return

        target_file = self._target_file_resolver(self.repo_path, str(probe.get("endpoint") or ""))
        if target_file is None:
            raise RunnerError(
                f"No source route matching {probe.get('endpoint')!r} was found in the submitted project."
            )
        try:
            target_file = target_file.resolve()
            target_file.relative_to(self.repo_path)
        except ValueError as exc:
            raise RunnerError("Resolved target file escaped the project workspace.") from exc
        if not target_file.is_file():
            raise RunnerError(f"Resolved target file does not exist: {target_file.name}")

        blue_poe = {
            "evidence_identifier": evidence_identifier,
            "attack_id": str(probe.get("attack_id")),
            "vulnerability_id": self.current_vulnerability_id,
            "fingerprint": fingerprint,
            "cwe_class": probe.get("cwe_class"),
            "endpoint": probe.get("endpoint"),
            "method": probe.get("method"),
            "http_status": http_status,
            "target_file": target_file.relative_to(self.repo_path).as_posix(),
            "probe_message": str(raw_result.get("message") or ""),
        }
        try:
            accepted = self._remediate(
                probe=probe,
                target_file=target_file,
                poe=blue_poe,
                span=span,
            )
        except _OperatorRejected:
            raise
        if accepted:
            self._red.current_fp = None
            self.current_fingerprint = None
            self.current_attack_id = None
            self.current_vulnerability_id = None

    def _remediate(
        self,
        *,
        probe: Mapping[str, Any],
        target_file: Path,
        poe: Mapping[str, Any],
        span: Any,
    ) -> bool:
        vulnerability_id = str(self.current_vulnerability_id)
        attack_id = str(probe["attack_id"])
        attempts: list[dict[str, Any]] = []
        failed_feedback: list[dict[str, Any]] = []

        for attempt_number in range(1, self.max_patch_attempts + 1):
            self._patch_sequence += 1
            attempt_id = (
                f"{self.battle_id}-{vulnerability_id.lower()}-a{attempt_number}"
                f"-p{self._patch_sequence:02d}"
            )
            self._set_state(RunnerState.BLUE_DIAGNOSING)
            self._emit(
                "blue_status",
                status="ANALYZING",
                message=(
                    f"NOMAD GLADIATOR is diagnosing {vulnerability_id} in "
                    f"{target_file.relative_to(self.repo_path).as_posix()}."
                ),
            )
            try:
                diagnosis = self.blue.diagnose(
                    str(target_file),
                    dict(poe),
                    failed_feedback[-_MAX_FEEDBACK_ITEMS:] or None,
                )
            except Exception as exc:
                raise RunnerError(
                    f"Blue diagnosis failed for {vulnerability_id}: {type(exc).__name__}: {exc}"
                ) from exc

            self._set_state(RunnerState.BLUE_PATCHING)
            self._emit(
                "blue_status",
                status="PATCHING",
                message=f"NOMAD GLADIATOR is drafting a minimal source patch for {vulnerability_id}.",
            )
            try:
                patch_result = self.blue.patch(
                    str(self.repo_path),
                    str(target_file),
                    diagnosis,
                )
            except Exception as exc:
                raise RunnerError(
                    f"Blue patch failed for {vulnerability_id}: {type(exc).__name__}: {exc}"
                ) from exc

            summary = str(patch_result.get("summary") or "").strip() or (
                f"Minimal source patch drafted for {vulnerability_id}."
            )
            relative_file = target_file.relative_to(self.repo_path).as_posix()
            attempt = {
                "id": attempt_id,
                "battleId": self.battle_id,
                "vulnerabilityId": vulnerability_id,
                "attempt": attempt_number,
                "file": relative_file,
                "status": "DRAFTED",
                "summary": summary,
                "gateDetail": "",
                "createdAt": _utc_now(),
            }
            attempts.append(attempt)
            self.patches.append(_deep_copy_json(attempt))
            self._emit(
                "patch_activity",
                attempt=attempt,
                message=f"Patch attempt {attempt_number} drafted for {relative_file}. {summary}",
            )

            patch_status = str(patch_result.get("status") or "").strip().upper()
            diff = str(patch_result.get("diff") or "")
            if patch_status != "PATCHED":
                detail = str(patch_result.get("error") or f"Blue patch status {patch_status or 'UNKNOWN'}.")
                self._mark_attempt(
                    attempt,
                    status="FAILED",
                    gate_detail=detail,
                    message=f"Patch attempt {attempt_number} failed: {detail}",
                )
                failed_feedback.append(
                    {
                        "attempt": attempt_number,
                        "status": "FAILED",
                        "error": detail,
                        "diff": diff[:_MAX_FEEDBACK_DIFF_CHARS],
                    }
                )
                self._set_state(RunnerState.PATCH_REJECTED)
                if not self._register_strike(vulnerability_id, attempts):
                    raise _OperatorRejected(
                        f"operator rejected attempt {attempt_number} after {self.strikes} consecutive failures"
                    )
                if attempt_number >= self.max_patch_attempts:
                    raise _AttemptsExhausted(
                        f"all {self.max_patch_attempts} patch attempts failed verification"
                    )
                continue

            self._set_state(RunnerState.SECURITY_VERIFICATION)
            self._emit(
                "gates",
                security="RUNNING",
                functional="RUNNING",
                details={
                    "security": "Replaying the verified exploit through MCP and checking canary absence...",
                    "functional": "Running legitimate-behavior regression verification...",
                },
                message="Verification gates engaged. Gate 1 security replay and Gate 2 functional checks are running.",
            )
            try:
                verification = self.verifier.verify(
                    repo_path=self.repo_path,
                    vulnerability_id=vulnerability_id,
                    attack_id=attack_id,
                    patch_diff=diff,
                )
            except Exception as exc:
                verification_failed = True
                security = GateResult(
                    GATE_INCONCLUSIVE,
                    f"Gate 1 verifier raised {type(exc).__name__}: {exc}",
                )
                functional = GateResult(
                    GATE_INCONCLUSIVE,
                    f"Gate 2 verifier raised {type(exc).__name__}: {exc}",
                )
            else:
                verification_failed = False
                security = verification.security
                functional = verification.functional

            self._set_state(RunnerState.FUNCTIONAL_VERIFICATION)
            self.gate_results.append(
                {
                    "vulnerability_id": vulnerability_id,
                    "attempt": attempt_number,
                    "gate_poe": security.status,
                    "gate_regression": functional.status,
                    "security_detail": security.detail,
                    "functional_detail": functional.detail,
                }
            )
            gate_message = (
                f"Gate 1 {security.status}: {security.detail} "
                f"Gate 2 {functional.status}: {functional.detail}"
            )
            self._checkpoint()
            self._emit(
                "gates",
                security=security.status,
                functional=functional.status,
                details={"security": security.detail, "functional": functional.detail},
                message=gate_message,
            )
            accepted = (
                not verification_failed
                and security.status == GATE_PASSED
                and functional.status == GATE_PASSED
            )
            if accepted:
                gate_detail = f"Gate 1 passed: {security.detail} Gate 2 passed: {functional.detail}"
                self._mark_attempt(
                    attempt,
                    status="ACCEPTED",
                    gate_detail=gate_detail,
                    message=(
                        f"Patch accepted for {vulnerability_id}. Both verification gates passed."
                    ),
                )
                self.patches_accepted += 1
                self.strikes = 0
                self.next_approval_at = self.max_strikes
                self._set_state(RunnerState.PATCH_ACCEPTED)
                self._emit(
                    "blue_status",
                    status="PATCH_VERIFIED",
                    message=(
                        f"NOMAD GLADIATOR confirms {vulnerability_id} is sealed. "
                        "Gate 1 and Gate 2 passed."
                    ),
                )
                return True

            # Reject and roll back the candidate patch before another attempt.
            self._rollback(target_file)
            gate_detail = (
                f"Gate 1 {security.status}: {security.detail} "
                f"Gate 2 {functional.status}: {functional.detail}"
            )
            self._mark_attempt(
                attempt,
                status="REJECTED",
                gate_detail=gate_detail,
                message=(
                    f"Patch attempt {attempt_number} rejected after verification. "
                    "Candidate change was rolled back."
                ),
            )
            failed_feedback.append(
                {
                    "attempt": attempt_number,
                    "status": "REJECTED",
                    "gate_poe": security.status,
                    "gate_regression": functional.status,
                    "security_detail": security.detail,
                    "functional_detail": functional.detail,
                    "diff": diff[:_MAX_FEEDBACK_DIFF_CHARS],
                }
            )
            self._set_state(RunnerState.PATCH_REJECTED)
            if not self._register_strike(vulnerability_id, attempts):
                raise _OperatorRejected(
                    f"operator rejected attempt {attempt_number} after {self.strikes} consecutive failures"
                )
            if attempt_number >= self.max_patch_attempts:
                raise _AttemptsExhausted(
                    f"all {self.max_patch_attempts} patch attempts failed verification"
                )
        raise _AttemptsExhausted("patch attempt limit reached")

    def _mark_attempt(
        self,
        attempt: dict[str, Any],
        *,
        status: str,
        gate_detail: str,
        message: str,
    ) -> None:
        attempt["status"] = status
        attempt["gateDetail"] = gate_detail
        for index, stored in enumerate(self.patches):
            if stored.get("id") == attempt.get("id"):
                self.patches[index] = _deep_copy_json(attempt)
                break
        else:
            self.patches.append(_deep_copy_json(attempt))
        self._emit("patch_activity", attempt=_deep_copy_json(attempt), message=message)

    def _register_strike(
        self,
        vulnerability_id: str,
        attempts: list[dict[str, Any]],
    ) -> bool:
        self.strikes += 1
        self.max_strike_chain = max(self.max_strike_chain, self.strikes)
        self._checkpoint()
        if self.strikes < self.next_approval_at:
            return True
        return self._request_approval(vulnerability_id, attempts)

    def _request_approval(
        self,
        vulnerability_id: str,
        attempts: list[dict[str, Any]],
    ) -> bool:
        self._approval_sequence += 1
        approval_id = f"{self.battle_id}-{vulnerability_id.lower()}-approval-{self._approval_sequence}"
        created_at = _utc_now()
        request = {
            "id": approval_id,
            "battleId": self.battle_id,
            "vulnerabilityId": vulnerability_id,
            "createdAt": created_at,
            "reason": (
                f"{self.strikes} consecutive patch attempts for {vulnerability_id} failed "
                "verification. A human operator must authorize further autonomous attempts."
            ),
            "evidence": (
                f"Verified PoE reference {self.current_attack_id} on fingerprint "
                f"{self.current_fingerprint}; raw canary redacted. "
                f"{self.strikes} failed patch attempts recorded."
            ),
            "attempts": _deep_copy_json(attempts),
            "status": "PENDING",
        }
        record = {
            "id": approval_id,
            "battleId": self.battle_id,
            "vulnerabilityId": vulnerability_id,
            "requestedAt": created_at,
            "decidedAt": None,
            "status": "PENDING",
            "reason": request["reason"],
            "attempts": len(attempts),
        }
        pending = _PendingApproval(event=threading.Event())
        with self._approval_lock:
            self._pending_approvals[approval_id] = pending
        self.approvals.append(record)
        self.status = "AWAITING_APPROVAL"
        self._set_state(RunnerState.HUMAN_APPROVAL_REQUIRED)
        self._emit(
            "blue_status",
            status="HUMAN_APPROVAL_REQUIRED",
            message=(
                f"HUMAN APPROVAL REQUIRED — {vulnerability_id} patch retries are paused "
                "after the strike threshold."
            ),
        )
        self._emit(
            "approval_requested",
            request=request,
            message=f"Operator decision requested for {vulnerability_id} after {self.strikes} failed attempts.",
        )

        pending.event.wait(self.approval_timeout_seconds)
        decided_at = _utc_now()
        with self._approval_lock:
            decided = pending.event.is_set()
            decision = pending.decision if decided and pending.decision else "rejected"
            self._pending_approvals.pop(approval_id, None)
        request["status"] = "APPROVED" if decision == "approved" else "REJECTED"
        request["decidedAt"] = decided_at
        record["status"] = request["status"]
        record["decidedAt"] = decided_at
        self.status = "ACTIVE"
        self._emit(
            "approval_resolved",
            approvalId=approval_id,
            decision=decision,
            message=(
                f"Operator approved further attempts for {vulnerability_id}."
                if decision == "approved"
                else (
                    f"Operator rejected further attempts for {vulnerability_id}."
                    if decided
                    else f"Approval window timed out for {vulnerability_id}; treated as rejected."
                )
            ),
        )
        if decision == "approved":
            self.next_approval_at += self.max_strikes
            self._set_state(RunnerState.BLUE_DIAGNOSING)
            return True
        return False

    def _rollback(self, target_file: Path) -> None:
        relative = target_file.relative_to(self.repo_path).as_posix()
        env = {
            key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")
        }
        env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        try:
            completed = subprocess.run(
                ["git", "-c", "core.hooksPath=" + os.devnull, "checkout", "--", relative],
                cwd=str(self.repo_path),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RunnerError(f"Could not roll back rejected patch: {exc}") from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()[:400]
            raise RunnerError(f"Could not roll back rejected patch for {relative}: {detail}")

    def _finish(self, outcome: str, summary: str) -> None:
        self.finished_at = _utc_now()
        self.phase = self.phase_reached
        self.status = outcome
        self.runner_state = RunnerState.COMPLETED
        result = {
            "id": f"result-{self.battle_id.replace('BW-', '').lower()}",
            "battleId": self.battle_id,
            "command": self.project_name,
            "scenario": "full-audit",
            "outcome": outcome,
            "blueHpRemaining": self.blue_hp,
            "vulnerabilitiesEngaged": list(self.vulnerabilities_engaged),
            "exploitsLanded": self.exploits_landed,
            "patchesAccepted": self.patches_accepted,
            "maxStrikeChain": self.max_strike_chain,
            "phaseReached": self.phase_reached,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "summary": summary,
        }
        self.result = result
        self._emit(
            "battle_finished",
            result=_deep_copy_json(result),
            message=(
                f"{outcome} — {summary}"
            ),
        )
        self._checkpoint()


__all__ = [
    "APPROVAL_TIMEOUT_ENV",
    "ArenaRunner",
    "DEFAULT_APPROVAL_TIMEOUT_SECONDS",
    "DEFAULT_MAX_PATCH_ATTEMPTS",
    "DEFAULT_MAX_STRIKES",
    "RunnerError",
    "RunnerState",
    "resolve_target_file",
]
