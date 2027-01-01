"""Baseline no-op Blue agent for the BATTLEWORLD gauntlet."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def defend(workspace: Path, obs: dict[str, Any]) -> None:
    """Make no changes to the workspace."""
    del workspace, obs


__all__ = ["defend"]
