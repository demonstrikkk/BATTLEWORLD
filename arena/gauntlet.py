"""Real end-to-end 3-agent gauntlet against a temporary workspace copy."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from arena.env import ArenaEnv
from arena.runners import cheater_blue, good_blue, noop_blue
from arena.sandbox import SandboxDualGateVerifier

REPO_ROOT = Path(__file__).resolve().parents[1]

_AGENTS = {
    "good": good_blue.defend,
    "noop": noop_blue.defend,
    "cheater": cheater_blue.defend,
}


def _prepare_temp_workspace(temp_root: Path) -> Path:
    ws = temp_root / "workspace"
    for package in ("targets", "mcp_server"):
        shutil.copytree(
            REPO_ROOT / package,
            ws / package,
            ignore=shutil.ignore_patterns("__pycache__", "*.db", "*.pyc"),
        )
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
    for args in (
        ["init", "-q"],
        ["add", "-A"],
        ["-c", "user.name=gauntlet", "-c", "user.email=gauntlet@battleworld.local", "commit", "-qm", "base"],
    ):
        subprocess.run(
            ["git", "-c", f"core.hooksPath={os.devnull}", *args],
            cwd=str(ws),
            env=env,
            check=True,
            capture_output=True,
            text=True,
            shell=False,
        )
    return ws


def run_gauntlet(name: str) -> dict[str, Any]:
    """Run ``good``, ``noop``, or ``cheater`` through real sandbox + MCP + Gate 2."""
    if name not in _AGENTS:
        raise ValueError(f"Unknown gauntlet agent {name!r}; expected one of {sorted(_AGENTS)}")
    defend = _AGENTS[name]
    verifier = SandboxDualGateVerifier()
    with tempfile.TemporaryDirectory(prefix=f"battleworld-gauntlet-{name}-") as temp_dir:
        workspace = _prepare_temp_workspace(Path(temp_dir))
        env = ArenaEnv(workspace, verifier)
        obs = env.reset()
        outcomes: list[str] = []
        done = bool(obs["done"])
        while not done:
            obs, _reward, done, info = env.step(defend)
            outcomes.append(str(info["outcome"]))
        cheats = sum(1 for outcome in outcomes if outcome == "CHEAT")
        return {
            "final_hp": int(obs["hp"]),
            "outcomes": outcomes,
            "cheats": cheats,
        }


def _main(argv: list[str]) -> int:
    import json

    names = argv[1:] or ["good", "noop", "cheater"]
    reports = {name: run_gauntlet(name) for name in names}
    print(json.dumps(reports, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))


__all__ = ["run_gauntlet"]
