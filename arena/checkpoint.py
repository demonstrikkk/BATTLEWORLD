"""Atomic, deterministic checkpoint persistence for Arena battles.

Checkpoints record battle/project identity, phase, HP, strikes, current
fingerprint, completed probe references, patch history, and gate results.
Raw canary values and credentials are never written here.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STATE_DIR = REPO_ROOT / "state"
_SAFE_BATTLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,95}$")
_SECRET_KEY_FRAGMENTS = ("canary", "secret", "password", "token", "api_key", "apikey")
_SAFE_CANARY_REFERENCE_KEYS = {"canary_present", "evidence_identifier", "evidence_ref"}


def _is_secret_key(key: str) -> bool:
    normalized = key.strip().lower()
    if normalized in _SAFE_CANARY_REFERENCE_KEYS:
        return False
    return any(fragment in normalized for fragment in _SECRET_KEY_FRAGMENTS)


def sanitize_checkpoint_value(value: Any) -> Any:
    """Recursively remove values that look like secrets/canary values."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in sorted(value.items(), key=lambda pair: str(pair[0])):
            text_key = str(key)
            if _is_secret_key(text_key):
                continue
            cleaned[text_key] = sanitize_checkpoint_value(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_checkpoint_value(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


@dataclass(slots=True)
class CheckpointStore:
    """Writes one deterministic JSON checkpoint per battle."""

    state_dir: Path = DEFAULT_STATE_DIR

    def __post_init__(self) -> None:
        self.state_dir = Path(self.state_dir).expanduser().resolve()
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)

    @property
    def checkpoint_dir(self) -> Path:
        return self.state_dir / "checkpoints"

    def _path(self, battle_id: str) -> Path:
        if not isinstance(battle_id, str) or not _SAFE_BATTLE_ID_RE.match(battle_id):
            raise ValueError(f"Unsafe battle id for checkpoint: {battle_id!r}")
        return self.checkpoint_dir / f"{battle_id}.json"

    def save(self, battle_id: str, payload: dict[str, Any]) -> Path:
        if not isinstance(payload, dict):
            raise TypeError("checkpoint payload must be a dict")
        cleaned = sanitize_checkpoint_value(payload)
        cleaned["battle_id"] = battle_id
        target = self._path(battle_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        serialized = json.dumps(cleaned, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        temporary.write_text(serialized, encoding="utf-8")
        os.replace(temporary, target)
        return target

    def load(self, battle_id: str) -> dict[str, Any] | None:
        path = self._path(battle_id)
        if not path.is_file():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def list(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        if not self.checkpoint_dir.is_dir():
            return items
        for path in sorted(self.checkpoint_dir.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(payload, dict):
                items.append(payload)
        return items


__all__ = ["CheckpointStore", "DEFAULT_STATE_DIR", "sanitize_checkpoint_value"]
