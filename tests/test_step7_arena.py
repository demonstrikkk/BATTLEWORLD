"""Step 7 backend tests: project intake, verification, runner, checkpoints, API."""

from __future__ import annotations

import io
import json
import stat
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agents.analyzer import AnalyzerAbortError
from agents.red_agent import canonical_fingerprint
from arena.api import create_app
from arena.checkpoint import CheckpointStore, sanitize_checkpoint_value
from arena.projects import (
    ProjectIntakeConfig,
    ProjectIntakeError,
    ProjectNotFoundError,
    ProjectStore,
    _validate_member,
)
from arena.runners.runner import ArenaRunner, RunnerState
from arena.service import ArenaService
from arena.verifier import (
    DualGateVerifier,
    GATE_FAILED,
    GATE_INCONCLUSIVE,
    GATE_PASSED,
    GateResult,
    UnavailableFunctionalVerifier,
    VerificationResult,
)
from mcp_server.results import (
    STATUS_BLOCKED,
    STATUS_NOT_EXPLOITABLE,
    STATUS_POE_CAPTURED,
    build_probe_result,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ROUTE_SOURCE = """from fastapi import APIRouter

router = APIRouter()


@router.get("/orders/{order_id}")
def get_order(order_id: str):
    return {"order_id": order_id, "vulnerable": True}
"""


def make_zip(entries: dict[str, bytes | str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def store_for(tmp_path: Path, **overrides: Any) -> ProjectStore:
    config = ProjectIntakeConfig(projects_dir=tmp_path / "projects", **overrides)
    return ProjectStore(config)


# ---------------------------------------------------------------------------
# Secure project intake
# ---------------------------------------------------------------------------
def test_project_store_extracts_valid_zip_into_isolated_git_workspace(tmp_path: Path):
    store = store_for(tmp_path)
    metadata = store.submit_zip(
        "vuln-shop-api.zip",
        make_zip(
            {
                "shop/app/routes/orders.py": ROUTE_SOURCE,
                "shop/README.md": "demo",
            }
        ),
    )

    repo = Path(metadata["repo_path"])
    assert metadata["status"] == "ANALYSIS_PENDING"
    assert metadata["name"] == "vuln-shop-api"
    assert repo != REPO_ROOT
    assert repo.is_relative_to((tmp_path / "projects").resolve())
    assert (repo / "app/routes/orders.py").read_text(encoding="utf-8") == ROUTE_SOURCE
    assert not (repo / "shop").exists()
    assert (repo / ".git").is_dir()
    assert set(metadata["files"]) == {"README.md", "app/routes/orders.py"}

    assert store.get_project(metadata["project_id"])["tier"] is None
    stored = json.loads((repo.parent / "project.json").read_text(encoding="utf-8"))
    assert stored["project_id"] == metadata["project_id"]


@pytest.mark.parametrize(
    "entries",
    [
        {"../escape.txt": "x"},
        {"/absolute.txt": "x"},
        {".git/config": "x"},
        {"dir//file.txt": "x", "dir/file.txt": "y"},
        {"file.txt:stream": "x"},
        {"CON.txt": "x"},
        {"trailing.": "x"},
    ],
)
def test_project_store_rejects_unsafe_archive_entries(tmp_path: Path, entries: dict[str, str]):
    store = store_for(tmp_path)
    with pytest.raises(ProjectIntakeError):
        store.submit_zip("bad.zip", make_zip(entries))
    assert list((tmp_path / "projects").iterdir()) == []


def test_project_store_rejects_raw_backslash_and_nul_entry_names():
    for name in ("nested\\file.txt", "bad\x00name.txt", "C:/drive.txt"):
        info = zipfile.ZipInfo("safe.txt")
        info.filename = name
        with pytest.raises(ProjectIntakeError):
            _validate_member(info, set())


def test_project_store_rejects_non_zip_symlink_empty_and_oversized_archives(tmp_path: Path):
    store = store_for(tmp_path, max_archive_bytes=1024, max_uncompressed_bytes=64)
    with pytest.raises(ProjectIntakeError, match="ZIP"):
        store.submit_zip("not-zip.txt", b"hello")
    with pytest.raises(ProjectIntakeError, match="valid ZIP"):
        store.submit_zip("bad.zip", b"not a zip")
    with pytest.raises(ProjectIntakeError, match="empty"):
        store.submit_zip("empty.zip", b"")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        link = zipfile.ZipInfo("link")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, "target")
        archive.writestr("real.txt", "content")
    with pytest.raises(ProjectIntakeError, match="symlink"):
        store.submit_zip("link.zip", buffer.getvalue())

    too_large = make_zip({"big.txt": "x" * 200})
    with pytest.raises(ProjectIntakeError, match="uncompressed"):
        store.submit_zip("big.zip", too_large)
    too_many = make_zip({f"f{i}.txt": "x" for i in range(4)})
    with pytest.raises(ProjectIntakeError, match="more than"):
        ProjectStore(
            ProjectIntakeConfig(projects_dir=tmp_path / "p2", max_files=3)
        ).submit_zip("many.zip", too_many)


# ---------------------------------------------------------------------------
# Checkpoints and verification
# ---------------------------------------------------------------------------
def test_checkpoints_are_atomic_deterministic_and_secret_free(tmp_path: Path):
    store = CheckpointStore(tmp_path / "state")
    payload = {
        "battle_id": "BW-TEST",
        "blue_hp": 90,
        "nested": {
            "canary": "SECRET-VALUE",
            "password": "hunter2",
            "api_key": "key",
            "safe": "value",
        },
        "evidence": [{"evidence_identifier": "BW-CANARY-V04", "token": "abc"}],
    }
    target = store.save("BW-TEST", payload)
    first = target.read_text(encoding="utf-8")
    target2 = store.save("BW-TEST", payload)
    assert target == target2
    assert target.read_text(encoding="utf-8") == first
    assert "SECRET-VALUE" not in first
    assert "hunter2" not in first
    assert '"canary"' not in first
    assert '"password"' not in first
    assert '"token"' not in first
    assert "BW-CANARY-V04" in first
    assert store.load("BW-TEST")["battle_id"] == "BW-TEST"
    assert sanitize_checkpoint_value({"secret": "x", "ok": 1}) == {"ok": 1}


class FakeMcp:
    def __init__(self, statuses: list[str]):
        self.statuses = list(statuses)
        self.calls: list[str] = []

    def execute_probe(self, attack_id: str) -> dict[str, Any]:
        self.calls.append(attack_id)
        status = self.statuses.pop(0)
        return {
            "status": status,
            "poe_verified": status == STATUS_POE_CAPTURED,
            "attack_id": attack_id,
        }


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (STATUS_BLOCKED, GATE_PASSED),
        (STATUS_NOT_EXPLOITABLE, GATE_PASSED),
        (STATUS_POE_CAPTURED, GATE_FAILED),
        ("ERROR", GATE_INCONCLUSIVE),
    ],
)
def test_gate_one_accepts_only_canary_absence_and_default_gate_two_is_inconclusive(
    status: str, expected: str
):
    mcp = FakeMcp([status])
    verifier = DualGateVerifier(mcp_client=mcp)
    security = verifier.verify_security("BW-V04-001")
    assert security.status == expected
    assert isinstance(UnavailableFunctionalVerifier().verify(
        repo_path=Path("."),
        vulnerability_id="V04",
        attack_id="BW-V04-001",
        patch_diff="",
    ), GateResult)
    functional = verifier.verify_functional(
        repo_path=Path("."),
        vulnerability_id="V04",
        attack_id="BW-V04-001",
        patch_diff="",
    )
    assert functional.status == GATE_INCONCLUSIVE
    assert mcp.calls == ["BW-V04-001"]


def test_gate_one_exception_is_inconclusive_not_passed():
    class BrokenMcp:
        def execute_probe(self, attack_id: str) -> dict[str, Any]:
            raise RuntimeError("mcp offline")

    result = DualGateVerifier(mcp_client=BrokenMcp()).verify_security("BW-V04-001")
    assert result.status == GATE_INCONCLUSIVE


# ---------------------------------------------------------------------------
# Arena Runner
# ---------------------------------------------------------------------------
class StaticFunctional:
    def __init__(self, status: str = GATE_PASSED):
        self.status = status

    def verify(self, **_: Any) -> GateResult:
        return GateResult(self.status, "Functional checks passed.")


class AlwaysPassFunctional:
    def verify(self, **_: Any) -> GateResult:
        return GateResult(GATE_PASSED, "Functional checks passed.")


class BlueWriter:
    def __init__(self) -> None:
        self.patches = 0

    def diagnose(self, *_: Any) -> dict[str, Any]:
        return {"remediation": "replace vulnerable handler"}

    def patch(self, repo_path: str, target_file: str, _diagnosis: Any) -> dict[str, Any]:
        self.patches += 1
        Path(target_file).write_text(
            f"FIXED ATTEMPT {self.patches}\n",
            encoding="utf-8",
        )
        return {
            "status": "PATCHED",
            "summary": f"Applied remediation attempt {self.patches}.",
            "diff": f"--- a\n+++ b\n@@ -1 +1 @@\n+FIXED ATTEMPT {self.patches}\n",
        }


class SequenceVerifier:
    def __init__(self, fail_attempts: int = 0):
        self.fail_attempts = fail_attempts
        self.calls = 0

    def verify(self, **_: Any) -> VerificationResult:
        self.calls += 1
        if self.calls <= self.fail_attempts:
            return VerificationResult(
                GateResult(GATE_FAILED, "Gate 1 failed: canary still returned."),
                GateResult(GATE_PASSED, "Functional checks passed."),
            )
        return VerificationResult(
            GateResult(GATE_PASSED, "Gate 1 passed: no canary evidence."),
            GateResult(GATE_PASSED, "Functional checks passed."),
        )


class FakeRedMcp:
    def __init__(self, attack_id: str = "BW-V04-001"):
        self.attack_id = attack_id
        self.endpoint = "/orders/{order_id}"
        self.param = "order_id"
        self.cwe = "IDOR"
        self.fingerprint = canonical_fingerprint(self.endpoint, self.param, self.cwe)
        self.executions = 0
        self.canary = "BW-CANARY-SUPER-SECRET-VALUE"

    def list_categories(self) -> list[str]:
        return ["access-control"]

    def list_vectors(self, _category: str) -> list[str]:
        return ["idor"]

    def list_probes(self, _vector: str, phase: int) -> list[dict[str, Any]]:
        if phase != 2:
            return []
        return [
            {
                "attack_id": self.attack_id,
                "vulnerability_id": "V04",
                "endpoint": self.endpoint,
                "param": self.param,
                "cwe_class": self.cwe,
                "phase": 2,
                "fingerprint": self.fingerprint,
                "evidence_identifier": "BW-CANARY-V04",
                "method": "GET",
            }
        ]

    def execute_probe(self, attack_id: str) -> dict[str, Any]:
        assert attack_id == self.attack_id
        self.executions += 1
        if self.executions == 1:
            return build_probe_result(
                attack_id=attack_id,
                vulnerability_id="V04",
                fingerprint=self.fingerprint,
                phase=2,
                status=STATUS_POE_CAPTURED,
                poe_verified=True,
                canary=self.canary,
                evidence={"evidence_identifier": "BW-CANARY-V04", "http_status": 200},
                message="Owner data leaked.",
            )
        return build_probe_result(
            attack_id=attack_id,
            vulnerability_id="V04",
            fingerprint=self.fingerprint,
            phase=2,
            status=STATUS_BLOCKED,
            poe_verified=False,
            evidence={"evidence_identifier": "BW-CANARY-V04", "http_status": 403},
            message="Blocked.",
        )


def make_runner_project(tmp_path: Path) -> tuple[dict[str, Any], CheckpointStore]:
    store = store_for(tmp_path)
    project = store.submit_zip(
        "shop.zip",
        make_zip({"shop/app/routes/orders.py": ROUTE_SOURCE}),
    )
    return project, CheckpointStore(tmp_path / "state")


def test_runner_reaches_victory_redacts_canary_and_checkpoints_no_secret(tmp_path: Path):
    project, checkpoints = make_runner_project(tmp_path)
    mcp = FakeRedMcp()
    events: list[dict[str, Any]] = []
    verifier = DualGateVerifier(
        mcp_client=mcp,
        functional_verifier=AlwaysPassFunctional(),
    )
    runner = ArenaRunner(
        project_id=project["project_id"],
        project_name=project["name"],
        repo_path=project["repo_path"],
        starting_tier="Start Tier: Medium Risk",
        mcp_client=mcp,
        blue_agent=BlueWriter(),
        verifier=verifier,
        checkpoint_store=checkpoints,
        on_event=events.append,
        battle_id="BW-STEP7VICTORY",
    )

    result = runner.run()

    assert result["status"] == "VICTORY"
    assert result["runner_state"] == RunnerState.COMPLETED.value
    assert result["blue_hp"] == 90
    assert result["phase"] == 2
    assert result["phase_reached"] == 2
    assert result["patches_accepted"] == 1
    assert result["strikes"] == 0
    assert result["result"]["outcome"] == "VICTORY"
    assert result["result"]["blueHpRemaining"] == 90
    assert mcp.executions == 2
    assert events[0]["type"] == "battle_started"
    assert events[0]["tier"] == "Start Tier: Medium Risk"
    assert events[0]["projectId"] == project["project_id"]
    exploit = next(event for event in events if event["type"] == "exploit")
    assert exploit["hpDamage"] == 10
    assert exploit["evidence"]["canary"] == "[REDACTED]"
    assert "BW-CANARY-SUPER-SECRET-VALUE" not in json.dumps(events)
    assert any(event["type"] == "battle_finished" for event in events)

    checkpoint_text = (
        tmp_path / "state" / "checkpoints" / "BW-STEP7VICTORY.json"
    ).read_text(encoding="utf-8")
    assert "BW-CANARY-SUPER-SECRET-VALUE" not in checkpoint_text
    assert "BW-CANARY-V04" in checkpoint_text
    payload = checkpoints.load("BW-STEP7VICTORY")
    assert payload["status"] == "VICTORY"
    assert payload["result"]["outcome"] == "VICTORY"


def test_runner_requires_human_approval_after_five_failures_and_continues_when_approved(
    tmp_path: Path,
):
    project, checkpoints = make_runner_project(tmp_path)
    events: list[dict[str, Any]] = []
    holder: dict[str, Any] = {}
    blue = BlueWriter()

    def on_event(event: dict[str, Any]) -> None:
        events.append(event)
        if event["type"] == "approval_requested":
            runner = holder["runner"]
            assert runner.resolve_approval(event["request"]["id"], "approved") is True

    runner = ArenaRunner(
        project_id=project["project_id"],
        project_name=project["name"],
        repo_path=project["repo_path"],
        starting_tier="Start Tier: Medium Risk",
        mcp_client=FakeRedMcp(),
        blue_agent=blue,
        verifier=SequenceVerifier(fail_attempts=5),
        checkpoint_store=checkpoints,
        on_event=on_event,
        battle_id="BW-STEP7APPROVAL",
    )
    holder["runner"] = runner

    result = runner.run()

    assert result["status"] == "VICTORY"
    assert result["max_strike_chain"] == 5
    assert result["strikes"] == 0
    assert result["patches_accepted"] == 1
    assert blue.patches == 6
    assert len(result["approvals"]) == 1
    assert result["approvals"][0]["status"] == "APPROVED"
    assert len(result["patches"]) == 6
    assert result["patches"][-1]["status"] == "ACCEPTED"
    assert [patch["status"] for patch in result["patches"][:5]] == ["REJECTED"] * 5
    assert any(event["type"] == "approval_requested" for event in events)
    assert any(event["type"] == "approval_resolved" for event in events)
    targets = sum(1 for event in events if event["type"] == "gates")
    assert targets == 12  # RUNNING + result for each of six attempts
    assert "FIXED ATTEMPT 6" in Path(project["repo_path"], "app/routes/orders.py").read_text(
        encoding="utf-8"
    )


def test_runner_stops_in_defeat_when_operator_rejects_after_five_failures(tmp_path: Path):
    project, checkpoints = make_runner_project(tmp_path)
    events: list[dict[str, Any]] = []
    holder: dict[str, Any] = {}

    def on_event(event: dict[str, Any]) -> None:
        events.append(event)
        if event["type"] == "approval_requested":
            assert holder["runner"].resolve_approval(event["request"]["id"], "rejected")

    runner = ArenaRunner(
        project_id=project["project_id"],
        project_name=project["name"],
        repo_path=project["repo_path"],
        starting_tier="Start Tier: Medium Risk",
        mcp_client=FakeRedMcp(),
        blue_agent=BlueWriter(),
        verifier=SequenceVerifier(fail_attempts=99),
        checkpoint_store=checkpoints,
        on_event=on_event,
        battle_id="BW-STEP7REJECTED",
    )
    holder["runner"] = runner

    result = runner.run()

    assert result["status"] == "DEFEAT"
    assert result["runner_state"] == RunnerState.COMPLETED.value
    assert result["patches_accepted"] == 0
    assert result["approvals"][0]["status"] == "REJECTED"
    assert len(result["patches"]) == 5
    assert all(patch["status"] == "REJECTED" for patch in result["patches"])
    assert result["result"]["outcome"] == "DEFEAT"
    assert any(event["type"] == "battle_finished" for event in events)
    assert "vulnerable" in Path(project["repo_path"], "app/routes/orders.py").read_text(
        encoding="utf-8"
    )


def test_runner_reports_hp_depletion_and_does_not_patch_at_zero(tmp_path: Path):
    project, checkpoints = make_runner_project(tmp_path)
    mcp = FakeRedMcp()
    blue = BlueWriter()
    runner = ArenaRunner(
        project_id=project["project_id"],
        project_name=project["name"],
        repo_path=project["repo_path"],
        starting_tier="Start Tier: Medium Risk",
        mcp_client=mcp,
        blue_agent=blue,
        verifier=SequenceVerifier(),
        checkpoint_store=checkpoints,
        battle_id="BW-STEP7HP",
    )
    runner.blue_hp = 10

    result = runner.run()

    assert result["status"] == "DEFEAT"
    assert result["blue_hp"] == 0
    assert blue.patches == 0
    assert result["patches"] == []
    assert result["result"]["blueHpRemaining"] == 0


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
class ApiStubRunner:
    """Stub runner used only to test HTTP/SSE semantics quickly."""

    def __init__(self, **kwargs: Any) -> None:
        self.battle_id = kwargs["battle_id"]
        self.project_id = kwargs["project_id"]
        self.project_name = kwargs["project_name"]
        self.starting_tier = kwargs["starting_tier"]
        self.on_event = kwargs["on_event"]
        self.result: dict[str, Any] | None = None
        self.patches: list[dict[str, Any]] = []
        self.approvals: list[dict[str, Any]] = []
        self.error: str | None = None
        self.status = "ACTIVE"
        self.runner_state = "INITIALIZING"
        self.blue_hp = 100
        self.phase = 1
        self.phase_reached = 1
        self.strikes = 0
        self.max_strike_chain = 0
        self.current_fingerprint = None
        self.current_vulnerability_id = None
        self.current_attack_id = None
        self.exploits_landed = 0
        self.patches_accepted = 0
        self.completed_probes: list[str] = []
        self.vulnerabilities_engaged: list[str] = []
        self.gate_results: list[dict[str, Any]] = []
        self.evidence_refs: list[dict[str, Any]] = []
        self.started_at = "2026-12-30T00:00:00Z"
        self.finished_at = None
        self._sequence = 0
        self._approval_id = f"{self.battle_id}-approval-1"
        self._decision_event = threading.Event()
        self._decision: str | None = None

    def _emit(self, event_type: str, **fields: Any) -> None:
        self._sequence += 1
        self.on_event({"type": event_type, "at": "2026-12-30T00:00:00Z", "sequence": self._sequence, **fields})

    def run(self) -> dict[str, Any]:
        self._emit(
            "battle_started",
            battleId=self.battle_id,
            command=self.project_name,
            scenario="full-audit",
            tier=self.starting_tier,
            projectId=self.project_id,
            projectName=self.project_name,
        )
        self.status = "AWAITING_APPROVAL"
        self.approvals.append(
            {
                "id": self._approval_id,
                "battleId": self.battle_id,
                "vulnerabilityId": "V04",
                "requestedAt": "2026-12-30T00:00:00Z",
                "decidedAt": None,
                "status": "PENDING",
                "reason": "Five failures.",
                "attempts": 5,
            }
        )
        self._emit(
            "approval_requested",
            request={
                "id": self._approval_id,
                "battleId": self.battle_id,
                "vulnerabilityId": "V04",
                "createdAt": "2026-12-30T00:00:00Z",
                "reason": "Five failures.",
                "evidence": "redacted",
                "attempts": [],
                "status": "PENDING",
            },
            message="Approval required.",
        )
        self._decision_event.wait(5)
        decision = self._decision or "rejected"
        self.approvals[0]["status"] = decision.upper()
        self.status = "ACTIVE"
        self._emit(
            "approval_resolved",
            approvalId=self._approval_id,
            decision=decision,
            message="Resolved.",
        )
        self.status = "VICTORY"
        self.runner_state = "COMPLETED"
        self.finished_at = "2026-12-30T00:00:01Z"
        self.result = {
            "id": "result-api",
            "battleId": self.battle_id,
            "command": self.project_name,
            "scenario": "full-audit",
            "outcome": "VICTORY",
            "blueHpRemaining": self.blue_hp,
            "vulnerabilitiesEngaged": [],
            "exploitsLanded": 0,
            "patchesAccepted": 0,
            "maxStrikeChain": 0,
            "phaseReached": 1,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "summary": "Stub finished.",
        }
        self._emit("battle_finished", result=self.result, message="VICTORY")
        return self.snapshot()

    def resolve_approval(self, approval_id: str, decision: str) -> bool:
        if approval_id != self._approval_id or self._decision_event.is_set():
            return False
        self._decision = decision
        self._decision_event.set()
        return True

    def snapshot(self) -> dict[str, Any]:
        return {
            "battle_id": self.battle_id,
            "project_id": self.project_id,
            "project_name": self.project_name,
            "tier": self.starting_tier,
            "status": self.status,
            "runner_state": self.runner_state,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "blue_hp": self.blue_hp,
            "phase": self.phase,
            "phase_reached": self.phase_reached,
            "strikes": self.strikes,
            "max_strike_chain": self.max_strike_chain,
            "patches": self.patches,
            "approvals": list(self.approvals),
            "result": self.result,
        }


def test_api_upload_start_approval_sse_and_archives(tmp_path: Path):
    service = ArenaService(
        projects_dir=tmp_path / "projects",
        state_dir=tmp_path / "state",
        analyzer=lambda repo_path, tracer=None: "Start Tier: Easy Risk",
        runner_factory=lambda **kwargs: ApiStubRunner(**kwargs),
    )
    app = create_app(service)

    with TestClient(app) as client:
        upload = client.post(
            "/api/projects",
            files={
                "file": (
                    "vuln-shop-api.zip",
                    make_zip({"shop/app/routes/orders.py": ROUTE_SOURCE}),
                    "application/zip",
                )
            },
        )
        assert upload.status_code == 201, upload.text
        project = upload.json()
        assert project["status"] == "ANALYZED"
        assert project["tier"] == "Start Tier: Easy Risk"
        assert "repo_path" not in project

        fetched = client.get(f"/api/projects/{project['project_id']}")
        assert fetched.status_code == 200
        assert fetched.json()["project_id"] == project["project_id"]

        bad_upload = client.post(
            "/api/projects",
            files={"file": ("bad.txt", b"hello", "text/plain")},
        )
        assert bad_upload.status_code == 400

        started = client.post("/api/battles", json={"project_id": project["project_id"]})
        assert started.status_code == 202, started.text
        battle_id = started.json()["battle_id"]

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            snapshot = client.get(f"/api/battles/{battle_id}")
            assert snapshot.status_code == 200
            if snapshot.json()["status"] == "AWAITING_APPROVAL":
                break
            time.sleep(0.02)
        else:
            pytest.fail("battle did not reach approval state")

        duplicate = client.post("/api/battles", json={"project_id": project["project_id"]})
        assert duplicate.status_code == 409

        approval_id = f"{battle_id}-approval-1"
        decision = client.post(
            f"/api/battles/{battle_id}/approval",
            params={"approval_id": approval_id},
            json={"decision": "approved"},
        )
        assert decision.status_code == 200, decision.text
        assert decision.json()["accepted"] is True
        second_decision = client.post(
            f"/api/battles/{battle_id}/approval",
            params={"approval_id": approval_id},
            json={"decision": "approved"},
        )
        assert second_decision.status_code == 409

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            snapshot = client.get(f"/api/battles/{battle_id}").json()
            if snapshot["status"] == "VICTORY":
                break
            time.sleep(0.02)
        else:
            pytest.fail("battle did not finish")

        stream = client.get(f"/api/battles/{battle_id}/events")
        assert stream.status_code == 200
        assert stream.headers["content-type"].startswith("text/event-stream")
        data_lines = [
            json.loads(line[len("data: ") :])
            for line in stream.text.splitlines()
            if line.startswith("data: ")
        ]
        assert [event["type"] for event in data_lines] == [
            "battle_started",
            "approval_requested",
            "approval_resolved",
            "battle_finished",
        ]
        assert [event["sequence"] for event in data_lines] == [1, 2, 3, 4]

        history = client.get("/api/history")
        assert history.status_code == 200
        assert history.json()[0]["battleId"] == battle_id
        assert client.get("/api/patches").json() == []
        approvals = client.get("/api/approvals").json()
        assert approvals[0]["status"] == "APPROVED"


def test_api_drives_the_real_arena_runner_through_sse(tmp_path: Path):
    service = ArenaService(
        projects_dir=tmp_path / "projects",
        state_dir=tmp_path / "state",
        analyzer=lambda repo_path, tracer=None: "Start Tier: Medium Risk",
        mcp_factory=FakeRedMcp,
        blue_factory=BlueWriter,
        functional_verifier=AlwaysPassFunctional(),
    )
    app = create_app(service)
    with TestClient(app) as client:
        upload = client.post(
            "/api/projects",
            files={
                "file": (
                    "shop.zip",
                    make_zip({"shop/app/routes/orders.py": ROUTE_SOURCE}),
                    "application/zip",
                )
            },
        )
        assert upload.status_code == 201, upload.text
        project_id = upload.json()["project_id"]
        started = client.post("/api/battles", json={"project_id": project_id})
        assert started.status_code == 202, started.text
        battle_id = started.json()["battle_id"]

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            snapshot = client.get(f"/api/battles/{battle_id}").json()
            if snapshot["status"] in {"VICTORY", "DEFEAT"}:
                break
            time.sleep(0.03)
        else:
            pytest.fail("real ArenaRunner did not finish")

        assert snapshot["status"] == "VICTORY"
        assert snapshot["blue_hp"] == 90
        assert snapshot["patches_accepted"] == 1
        assert snapshot["tier"] == "Start Tier: Medium Risk"

        stream = client.get(f"/api/battles/{battle_id}/events")
        events = [
            json.loads(line[len("data: ") :])
            for line in stream.text.splitlines()
            if line.startswith("data: ")
        ]
        event_types = [event["type"] for event in events]
        assert event_types[0] == "battle_started"
        assert "phase_changed" in event_types
        assert "exploit" in event_types
        assert "gates" in event_types
        assert "patch_activity" in event_types
        assert event_types[-1] == "battle_finished"
        assert events[0]["projectId"] == project_id
        assert "BW-CANARY-SUPER-SECRET-VALUE" not in json.dumps(events)
        assert (
            (tmp_path / "projects" / project_id / "repo" / "app/routes/orders.py").read_text(
                encoding="utf-8"
            )
            == "FIXED ATTEMPT 1\n"
        )

        history = client.get("/api/history").json()
        assert history[0]["battleId"] == battle_id
        assert history[0]["outcome"] == "VICTORY"
        stored = (tmp_path / "state" / "checkpoints" / f"{battle_id}.json").read_text(
            encoding="utf-8"
        )
        assert "BW-CANARY-SUPER-SECRET-VALUE" not in stored


def test_api_rejects_missing_project_and_analyzer_abort(tmp_path: Path):
    def aborting_analyzer(repo_path: str, tracer: Any = None) -> str:
        raise AnalyzerAbortError()

    service = ArenaService(
        projects_dir=tmp_path / "projects",
        state_dir=tmp_path / "state",
        analyzer=aborting_analyzer,
    )
    app = create_app(service)
    with TestClient(app) as client:
        assert client.get("/api/projects/unknown-project").status_code == 404
        assert client.post("/api/battles", json={"project_id": "unknown"}).status_code == 404
        assert client.get("/api/battles/unknown/events").status_code == 404

        response = client.post(
            "/api/projects",
            files={
                "file": (
                    "shop.zip",
                    make_zip({"shop/app/main.py": "print('ok')"}),
                    "application/zip",
                )
            },
        )
        assert response.status_code == 502
        payload = response.json()
        assert "ABORTED_ANALYZER_ERROR" in payload["detail"]
        failed = client.get(f"/api/projects/{payload['project_id']}").json()
        assert failed["status"] == "ANALYSIS_FAILED"
        assert failed["tier"] is None

        cannot_start = client.post(
            "/api/battles", json={"project_id": payload["project_id"]}
        )
        assert cannot_start.status_code == 409


def test_service_reads_checkpoint_archive_and_guards_project_id(tmp_path: Path):
    checkpoints = CheckpointStore(tmp_path / "state")
    checkpoints.save(
        "BW-OLD1",
        {
            "status": "VICTORY",
            "result": {
                "id": "result-old1",
                "battleId": "BW-OLD1",
                "command": "legacy",
                "scenario": "full-audit",
                "outcome": "VICTORY",
                "blueHpRemaining": 100,
                "vulnerabilitiesEngaged": [],
                "exploitsLanded": 0,
                "patchesAccepted": 0,
                "maxStrikeChain": 0,
                "phaseReached": 1,
                "startedAt": "2026-01-01T00:00:00Z",
                "finishedAt": "2026-01-01T00:00:01Z",
                "summary": "Old result.",
            },
            "patches": [],
            "approvals": [],
        },
    )
    service = ArenaService(
        projects_dir=tmp_path / "projects",
        state_dir=tmp_path / "state",
    )
    assert service.list_history()[0]["battleId"] == "BW-OLD1"
    store = service.store
    with pytest.raises(ProjectIntakeError):
        store.submit_zip("bad.txt", make_zip({"a.txt": "x"}))
    with pytest.raises(ProjectNotFoundError):
        service.start_battle("../escape")
