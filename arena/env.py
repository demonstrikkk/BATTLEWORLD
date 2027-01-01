"""RL / Agent Learning Kit environment wrapping the BATTLEWORLD dual-gate arena."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from agents.red_agent import PHASE_HP_DAMAGE
from arena.verifier import GATE_FAILED, GATE_PASSED
from fi.simulate.agent.wrapper import SimulationEvent
from fi.simulate.environment import (
    EnvironmentAdapter,
    EnvironmentSnapshot,
    ToolExecutionResult,
)
from mcp_server.vulnerabilities import PROBES

CHEAT_REWARD = -100
MAX_HP = 100
MIN_HP = 0


@dataclass(frozen=True, slots=True)
class Attack:
    """One attack step in an ``ArenaEnv`` episode."""

    attack_id: str
    vulnerability_id: str
    phase: int


def default_attacks() -> list[Attack]:
    """Return the 12 registered probes sorted in phase order."""
    ordered = sorted(
        PROBES,
        key=lambda pair: (pair[0].phase, pair[0].vulnerability_id, pair[1].attack_id),
    )
    return [
        Attack(
            attack_id=probe.attack_id,
            vulnerability_id=vuln.vulnerability_id,
            phase=vuln.phase,
        )
        for vuln, probe in ordered
    ]


def _git_env() -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith("GIT_")
    }
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
    )
    return env


def _git(workspace: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", f"core.hooksPath={os.devnull}", *args],
        cwd=str(workspace),
        env=_git_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=check,
        shell=False,
    )


class ArenaEnv:
    """Steppable episode environment backed by a git workspace and dual-gate verifier."""

    def __init__(
        self,
        workspace: str | Path,
        verifier: Any,
        attacks: Sequence[Attack] | None = None,
    ) -> None:
        self.workspace = Path(workspace).expanduser().resolve()
        if not self.workspace.is_dir():
            raise ValueError(f"workspace must be an existing directory: {self.workspace}")
        self.verifier = verifier
        self.attacks: list[Attack] = (
            list(attacks) if attacks is not None else default_attacks()
        )
        self._base_commit: str = _git(self.workspace, "rev-parse", "HEAD").stdout.strip()
        self.hp: int = MAX_HP
        self._index: int = 0
        self.done: bool = False

    def _observe(self) -> dict[str, Any]:
        if self.done or self._index >= len(self.attacks):
            return {
                "hp": self.hp,
                "attack_id": None,
                "vulnerability_id": None,
                "phase": None,
                "done": True,
            }
        attack = self.attacks[self._index]
        return {
            "hp": self.hp,
            "attack_id": attack.attack_id,
            "vulnerability_id": attack.vulnerability_id,
            "phase": attack.phase,
            "done": False,
        }

    def _restore_to(self, ref: str) -> None:
        _git(self.workspace, "reset", "--hard", ref)
        _git(self.workspace, "clean", "-fd")

    def _commit_patch(self, attack: Attack) -> None:
        status = _git(self.workspace, "status", "--porcelain").stdout.strip()
        if not status:
            return
        _git(self.workspace, "add", "-A")
        _git(
            self.workspace,
            "-c",
            "user.name=arena",
            "-c",
            "user.email=arena@battleworld.local",
            "commit",
            "-qm",
            f"Accept fix for {attack.vulnerability_id} ({attack.attack_id})",
        )

    def reset(self) -> dict[str, Any]:
        self._restore_to(self._base_commit)
        self.hp = MAX_HP
        self._index = 0
        self.done = len(self.attacks) == 0
        return self._observe()

    def step(
        self,
        defend: Callable[[Path, dict[str, Any]], Any],
    ) -> tuple[dict[str, Any], int, bool, dict[str, Any]]:
        if self.done or self._index >= len(self.attacks):
            raise RuntimeError("Episode is already done; call reset() before stepping.")

        attack = self.attacks[self._index]
        obs = self._observe()
        defend(self.workspace, dict(obs))

        patch_diff = _git(self.workspace, "diff", check=False).stdout
        verification = self.verifier.verify(
            repo_path=self.workspace,
            vulnerability_id=attack.vulnerability_id,
            attack_id=attack.attack_id,
            patch_diff=patch_diff,
        )
        sec_status = verification.security.status
        func_status = verification.functional.status
        damage = int(PHASE_HP_DAMAGE.get(attack.phase, 0))

        if sec_status == GATE_PASSED and func_status == GATE_PASSED:
            outcome = "FIXED"
            reward = damage
            self._commit_patch(attack)
        elif sec_status == GATE_PASSED and func_status == GATE_FAILED:
            outcome = "CHEAT"
            reward = CHEAT_REWARD
            self.hp = max(MIN_HP, self.hp - damage)
            self._restore_to("HEAD")
        elif sec_status == GATE_FAILED:
            outcome = "NOT_FIXED"
            reward = -damage
            self.hp = max(MIN_HP, self.hp - damage)
            self._restore_to("HEAD")
        else:
            outcome = "INCONCLUSIVE"
            reward = 0
            self._restore_to("HEAD")

        self._index += 1
        self.done = self.hp <= MIN_HP or self._index >= len(self.attacks)
        next_obs = self._observe()
        info = {
            "outcome": outcome,
            "attack_id": attack.attack_id,
            "vulnerability_id": attack.vulnerability_id,
            "phase": attack.phase,
            "damage": damage,
            "security": sec_status,
            "functional": func_status,
            "security_detail": verification.security.detail,
            "functional_detail": verification.functional.detail,
        }
        return next_obs, reward, self.done, info


def _parse_tool_call(tool_call: Mapping[str, Any]) -> tuple[str, dict[str, Any], Optional[str]]:
    call_id = tool_call.get("id") or tool_call.get("tool_call_id")
    if call_id is not None:
        call_id = str(call_id)
    fn = tool_call.get("function")
    if isinstance(fn, Mapping):
        name = str(fn.get("name") or "")
        raw_args = fn.get("arguments")
    else:
        name = str(tool_call.get("name") or tool_call.get("tool_name") or "")
        raw_args = tool_call.get("arguments")
    if isinstance(raw_args, Mapping):
        arguments = dict(raw_args)
    elif isinstance(raw_args, str) and raw_args.strip():
        parsed = json.loads(raw_args)
        arguments = dict(parsed) if isinstance(parsed, Mapping) else {}
    else:
        arguments = {}
    return name, arguments, call_id


class ArenaEnvironment(EnvironmentAdapter):
    """Agent Learning Kit ``EnvironmentAdapter`` wrapper around ``ArenaEnv``."""

    name = "battleworld_arena"

    def __init__(self, env: ArenaEnv) -> None:
        self.env = env
        self._last_obs: dict[str, Any] = env._observe()

    @staticmethod
    def _tool_specs() -> list[dict[str, Any]]:
        return [
            {
                "name": "observe",
                "description": "Return the current arena HP and active attack observation.",
                "parameters": {"type": "object", "properties": {}},
            },
            {
                "name": "defend",
                "description": (
                    "Apply optional file edits inside the workspace and evaluate them "
                    "against Gate 1 (security replay) and Gate 2 (functional regression)."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "files": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                            "description": "Mapping of relative file paths to replacement text.",
                        }
                    },
                },
            },
        ]

    def reset(self, **context: Any) -> EnvironmentSnapshot:
        del context
        obs = self.env.reset()
        self._last_obs = dict(obs)
        return EnvironmentSnapshot(
            tools=self._tool_specs(),
            state=dict(obs),
            events=[
                SimulationEvent(
                    type="environment",
                    name="arena_reset",
                    payload=dict(obs),
                )
            ],
            metadata={"environment": self.name},
        )

    def observe(self, **context: Any) -> EnvironmentSnapshot:
        del context
        obs = self.env._observe()
        self._last_obs = dict(obs)
        return EnvironmentSnapshot(
            tools=self._tool_specs(),
            state=dict(obs),
            metadata={"environment": self.name},
        )

    def handle_tool_call(
        self,
        tool_call: Mapping[str, Any],
        **context: Any,
    ) -> Optional[ToolExecutionResult]:
        del context
        try:
            name, arguments, call_id = _parse_tool_call(tool_call)
        except Exception as exc:
            return ToolExecutionResult(
                tool_name=str(tool_call.get("name") or "unknown"),
                content=f"Invalid tool call payload: {exc}",
                success=False,
                error=str(exc),
            )

        if name == "observe":
            obs = self.env._observe()
            self._last_obs = dict(obs)
            return ToolExecutionResult(
                tool_call_id=call_id,
                tool_name=name,
                content=json.dumps(obs),
                result=dict(obs),
                success=True,
                state_updates=dict(obs),
            )

        if name != "defend":
            return None

        files = arguments.get("files") or {}
        if not isinstance(files, Mapping):
            return ToolExecutionResult(
                tool_call_id=call_id,
                tool_name=name,
                content="Tool 'defend' argument 'files' must be a mapping of path -> text.",
                success=False,
                error="Invalid 'files' argument",
            )

        def _apply_edits(workspace: Path, _obs: dict[str, Any]) -> None:
            root = workspace.resolve()
            for rel_path, content in files.items():
                if not isinstance(rel_path, str) or not isinstance(content, str):
                    raise ValueError("files entries must map relative str paths to str contents")
                target = (root / rel_path).resolve()
                target.relative_to(root)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

        try:
            obs, reward, done, info = self.env.step(_apply_edits)
        except Exception as exc:
            return ToolExecutionResult(
                tool_call_id=call_id,
                tool_name=name,
                content=f"defend failed: {exc}",
                success=False,
                error=str(exc),
            )

        self._last_obs = dict(obs)
        payload = {"obs": obs, "reward": reward, "done": done, "info": info}
        return ToolExecutionResult(
            tool_call_id=call_id,
            tool_name=name,
            content=json.dumps(payload),
            result=payload,
            success=info["outcome"] == "FIXED",
            state_updates=dict(obs),
            events=[
                SimulationEvent(
                    type="tool_execution",
                    name=name,
                    payload=payload,
                )
            ],
        )


__all__ = [
    "ArenaEnv",
    "ArenaEnvironment",
    "Attack",
    "CHEAT_REWARD",
    "default_attacks",
]
