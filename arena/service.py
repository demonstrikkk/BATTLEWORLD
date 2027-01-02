"""Stateful Arena service used by the HTTP API and tests."""

from __future__ import annotations

import copy
import logging
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from agents.analyzer import AnalyzerAbortError, VALID_TIERS, analyze_target
from agents.blue_agent import BlueAgent
from arena.checkpoint import CheckpointStore
from arena.projects import (
    DEFAULT_PROJECTS_DIR,
    ProjectIntakeConfig,
    ProjectIntakeError,
    ProjectNotFoundError,
    ProjectStore,
    ProjectWorkspaceError,
)
from arena.functional_verifier import PytestFunctionalVerifier
from arena.runners.runner import ArenaRunner
from arena.sandbox import SandboxDualGateVerifier, SandboxMcpClient
from arena.verifier import (
    DualGateVerifier,
    FunctionalVerifier,
)
from mcp_server.client_adapter import McpClientAdapter
from telemetry.tracing import init_tracing, shutdown_tracing

logger = logging.getLogger(__name__)


class ProjectAnalysisError(RuntimeError):
    """Raised when the Analyzer cannot classify an uploaded project."""

    def __init__(self, project_id: str, message: str) -> None:
        super().__init__(message)
        self.project_id = project_id


@dataclass
class BattleRecord:
    runner: ArenaRunner
    events: list[dict[str, Any]] = field(default_factory=list)
    condition: threading.Condition = field(default_factory=threading.Condition)
    thread: threading.Thread | None = None
    finished: bool = False
    resources: list[Any] = field(default_factory=list)


class ArenaService:
    """Owns project intake, running battles, SSE event buffers, and archives."""

    def __init__(
        self,
        *,
        projects_dir: str | Path | None = None,
        state_dir: str | Path | None = None,
        analyzer: Callable[..., str] | None = None,
        mcp_factory: Callable[[], Any] | None = None,
        blue_factory: Callable[[], Any] | None = None,
        functional_verifier: FunctionalVerifier | None = None,
        verifier_factory: Callable[[Any], Any] | None = None,
        runner_factory: Callable[..., ArenaRunner] | None = None,
        checkpoint_store: CheckpointStore | None = None,
        tracer: Any = None,
        manage_tracing: bool = False,
    ) -> None:
        config = ProjectIntakeConfig.from_env(projects_dir=projects_dir)
        self.store = ProjectStore(config)
        self.projects_dir = self.store.root
        self.state_dir = (
            Path(state_dir).expanduser().resolve()
            if state_dir is not None
            else (self.projects_dir.parent if projects_dir is not None else Path(DEFAULT_PROJECTS_DIR).parent)
        )
        self.checkpoint_store = checkpoint_store or CheckpointStore(self.state_dir)
        self.analyzer = analyzer or analyze_target
        self.mcp_factory = mcp_factory
        self.blue_factory = blue_factory
        self.functional_verifier = functional_verifier
        self.verifier_factory = verifier_factory
        self.runner_factory = runner_factory
        self.tracer = tracer
        self.manage_tracing = manage_tracing
        self._provider: Any = None
        self._lock = threading.RLock()
        self._battles: dict[str, BattleRecord] = {}
        self._active_projects: dict[str, str] = {}
        if manage_tracing and self.tracer is None:
            self.tracer, self._provider = init_tracing("battleworld-arena")

    def close(self) -> None:
        with self._lock:
            records = list(self._battles.values())
        for record in records:
            with record.condition:
                record.condition.notify_all()
        if self._provider is not None:
            shutdown_tracing(self._provider)
            self._provider = None

    # -------------------------------------------------------------- projects
    def _classify_project(self, repo_path: Path) -> str:
        try:
            tier = self.analyzer(str(repo_path), tracer=self.tracer)
        except AnalyzerAbortError as exc:
            raise ProjectAnalysisError(
                "",
                "The Analyzer aborted and did not return a validated tier (ABORTED_ANALYZER_ERROR).",
            ) from exc
        except Exception as exc:
            raise ProjectAnalysisError(
                "",
                f"The Analyzer could not classify this project: {type(exc).__name__}",
            ) from exc
        if not isinstance(tier, str) or tier.strip() not in VALID_TIERS:
            raise ProjectAnalysisError(
                "",
                "The Analyzer returned a tier outside the four allowed canonical strings.",
            )
        return tier.strip()

    def submit_project(self, filename: str, archive_bytes: bytes) -> dict[str, Any]:
        metadata = self.store.submit_zip(filename, archive_bytes)
        project_id = metadata["project_id"]
        repo_path = Path(metadata["repo_path"])
        try:
            tier = self._classify_project(repo_path)
        except ProjectAnalysisError as exc:
            self.store.update_analysis(
                project_id,
                status="ANALYSIS_FAILED",
                error=str(exc),
            )
            raise ProjectAnalysisError(project_id, str(exc)) from exc
        return self.store.update_analysis(
            project_id,
            status="ANALYZED",
            tier=tier,
        )

    def get_project(self, project_id: str) -> dict[str, Any]:
        return self.store.get_project(project_id)

    # --------------------------------------------------------------- battles
    def _build_runner(
        self,
        *,
        project: dict[str, Any],
        battle_id: str,
        on_event: Callable[[dict[str, Any]], None],
    ) -> tuple[ArenaRunner, list[Any]]:
        repo_path = Path(project["repo_path"])
        common = {
            "project_id": project["project_id"],
            "project_name": project["name"],
            "repo_path": repo_path,
            "starting_tier": project["tier"],
            "checkpoint_store": self.checkpoint_store,
            "on_event": on_event,
            "tracer": self.tracer,
            "battle_id": battle_id,
        }
        if self.runner_factory is not None:
            return self.runner_factory(**common), []

        resources: list[Any] = []
        if self.mcp_factory is not None:
            mcp = self.mcp_factory()
        else:
            mcp = SandboxMcpClient(repo_path)
        resources.append(mcp)
        if self.blue_factory is not None:
            blue = self.blue_factory()
        else:
            blue = BlueAgent(tracer=self.tracer)
        if self.verifier_factory is not None:
            verifier = self.verifier_factory(mcp)
        elif self.functional_verifier is not None:
            verifier = DualGateVerifier(
                mcp_client=mcp,
                functional_verifier=self.functional_verifier,
            )
        elif self.mcp_factory is None:
            verifier = SandboxDualGateVerifier()
        else:
            verifier = DualGateVerifier(
                mcp_client=mcp,
                functional_verifier=PytestFunctionalVerifier(),
            )
        runner = ArenaRunner(
            **common,
            mcp_client=mcp,
            blue_agent=blue,
            verifier=verifier,
        )
        return runner, resources

    def start_battle(self, project_id: str) -> dict[str, Any]:
        project = self.store.get_project(project_id)
        if project.get("status") != "ANALYZED" or not project.get("tier"):
            raise ProjectWorkspaceError(
                "Project must finish Analyzer classification before a battle can start."
            )
        battle_id = f"BW-{uuid.uuid4().hex[:10].upper()}"
        with self._lock:
            active_battle = self._active_projects.get(project_id)
            if active_battle is not None:
                raise ProjectWorkspaceError(
                    f"Project {project_id} already has an active battle ({active_battle})."
                )
            self._active_projects[project_id] = battle_id
        record_holder: dict[str, Any] = {}

        def on_event(event: dict[str, Any]) -> None:
            record = record_holder.get("record")
            if record is None:
                return
            with record.condition:
                record.events.append(copy.deepcopy(event))
                record.condition.notify_all()

        try:
            runner, resources = self._build_runner(
                project=project,
                battle_id=battle_id,
                on_event=on_event,
            )
        except Exception:
            with self._lock:
                self._active_projects.pop(project_id, None)
            raise
        record = BattleRecord(runner=runner, resources=resources)
        record_holder["record"] = record

        def run() -> None:
            try:
                runner.run()
            finally:
                for resource in resources:
                    close = getattr(resource, "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception:
                            logger.debug("Arena resource cleanup failed", exc_info=True)
                with self._lock:
                    self._active_projects.pop(project_id, None)
                with record.condition:
                    record.finished = True
                    record.condition.notify_all()

        thread = threading.Thread(
            target=run,
            name=f"battleworld-runner-{battle_id}",
            daemon=True,
        )
        record.thread = thread
        with self._lock:
            self._battles[battle_id] = record
        thread.start()
        return {
            "battle_id": battle_id,
            "project_id": project_id,
            "status": "STARTING",
        }

    def _record(self, battle_id: str) -> BattleRecord:
        with self._lock:
            record = self._battles.get(battle_id)
        if record is None:
            raise KeyError(battle_id)
        return record

    def get_battle(self, battle_id: str) -> dict[str, Any]:
        record = self._record(battle_id)
        snapshot = record.runner.snapshot()
        snapshot["battle_id"] = battle_id
        snapshot["event_count"] = len(record.events)
        return snapshot

    def get_events(self, battle_id: str, after: int = 0) -> list[dict[str, Any]]:
        record = self._record(battle_id)
        with record.condition:
            events = list(record.events)
            finished = record.finished
        selected = [event for event in events if int(event.get("sequence", 0)) > after]
        if finished:
            for event in selected:
                event["_battle_finished"] = True
        return copy.deepcopy(selected)

    def is_finished(self, battle_id: str) -> bool:
        return self._record(battle_id).finished

    def submit_approval(
        self,
        battle_id: str,
        approval_id: str,
        decision: str,
    ) -> bool:
        record = self._record(battle_id)
        return record.runner.resolve_approval(approval_id, decision)

    # --------------------------------------------------------------- archive
    def list_history(self) -> list[dict[str, Any]]:
        results: dict[str, dict[str, Any]] = {}
        with self._lock:
            records = list(self._battles.values())
        for record in records:
            result = record.runner.result
            if isinstance(result, dict):
                results[str(result.get("battleId"))] = copy.deepcopy(result)
        for checkpoint in self.checkpoint_store.list():
            result = checkpoint.get("result")
            if isinstance(result, dict) and checkpoint.get("status") in {"VICTORY", "DEFEAT"}:
                battle_id = str(result.get("battleId") or checkpoint.get("battle_id"))
                results.setdefault(battle_id, copy.deepcopy(result))
        return sorted(
            results.values(),
            key=lambda item: str(item.get("finishedAt") or ""),
            reverse=True,
        )

    def list_patches(self) -> list[dict[str, Any]]:
        patches: dict[str, dict[str, Any]] = {}
        with self._lock:
            records = list(self._battles.values())
        for record in records:
            for attempt in record.runner.patches:
                patches[str(attempt.get("id"))] = copy.deepcopy(attempt)
        for checkpoint in self.checkpoint_store.list():
            for attempt in checkpoint.get("patches") or []:
                if isinstance(attempt, dict):
                    patches.setdefault(str(attempt.get("id")), copy.deepcopy(attempt))
        return sorted(
            patches.values(),
            key=lambda item: str(item.get("createdAt") or ""),
            reverse=True,
        )

    def list_approvals(self) -> list[dict[str, Any]]:
        approvals: dict[str, dict[str, Any]] = {}
        with self._lock:
            records = list(self._battles.values())
        for record in records:
            for approval in record.runner.approvals:
                approvals[str(approval.get("id"))] = copy.deepcopy(approval)
        for checkpoint in self.checkpoint_store.list():
            for approval in checkpoint.get("approvals") or []:
                if isinstance(approval, dict):
                    approvals.setdefault(str(approval.get("id")), copy.deepcopy(approval))
        return sorted(
            approvals.values(),
            key=lambda item: str(item.get("requestedAt") or ""),
            reverse=True,
        )


__all__ = [
    "ArenaService",
    "BattleRecord",
    "ProjectAnalysisError",
    "ProjectIntakeError",
    "ProjectNotFoundError",
    "ProjectWorkspaceError",
]
