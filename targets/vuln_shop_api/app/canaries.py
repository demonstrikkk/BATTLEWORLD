"""Runtime canary generation and placeholder resolution for the target."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_server.vulnerabilities import PROBES, VULNERABILITIES

MAX_CANARY_CHARS = 4096
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_IDENTIFIER_RE = re.compile(r"\bBW-CANARY-V(?:0[1-9]|1[0-2])\b")

VULNERABILITY_IDS: tuple[str, ...] = tuple(
    vulnerability.vulnerability_id for vulnerability in VULNERABILITIES
)
IDENTIFIER_BY_VULNERABILITY: dict[str, str] = {
    vulnerability.vulnerability_id: vulnerability.evidence_identifier
    for vulnerability in VULNERABILITIES
}
_PROBE_ID_BY_VULNERABILITY: dict[str, str] = {
    vulnerability.vulnerability_id: probe.attack_id
    for vulnerability, probe in PROBES
}

def _validate_seed(seed: str | None) -> str | None:
    if seed is None:
        return None
    if not isinstance(seed, str):
        raise ValueError("canary seed must be a string or None")
    if not seed.strip():
        return None
    if _CONTROL_CHARS_RE.search(seed):
        raise ValueError("canary seed must not contain control characters")
    return seed


def _validate_override(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("canary override values must be strings")
    candidate = value.strip()
    if not candidate or len(candidate) > MAX_CANARY_CHARS:
        raise ValueError("canary override value must be non-empty and bounded")
    if _CONTROL_CHARS_RE.search(candidate):
        raise ValueError("canary override value must not contain control characters")
    return candidate


def _parse_overrides_env(raw: str | None) -> dict[str, str]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid BATTLEWORLD_CANARIES_JSON: {exc}") from exc
    if not isinstance(parsed, Mapping):
        raise ValueError("BATTLEWORLD_CANARIES_JSON must contain a JSON object")
    return {
        key: _validate_override(value)
        for key, value in parsed.items()
        if isinstance(key, str)
    }


class CanaryManager:
    """Owns the per-vulnerability runtime canary values for one target run."""

    def __init__(
        self,
        *,
        seed: str | None = None,
        overrides: Mapping[str, str] | None = None,
        export_path: str | Path | None = None,
    ) -> None:
        self._seed = _validate_seed(seed)
        self._export_path = (
            Path(export_path).expanduser() if export_path not in (None, "") else None
        )
        validated_overrides: dict[str, str] = {}
        if overrides is not None:
            if not isinstance(overrides, Mapping):
                raise ValueError("canary overrides must be a mapping")
            for key, value in overrides.items():
                if not isinstance(key, str):
                    raise ValueError("canary override keys must be strings")
                validated_overrides[key] = _validate_override(value)

        self._values: dict[str, str] = {}
        self._values_by_identifier: dict[str, str] = {}
        for vulnerability_id in VULNERABILITY_IDS:
            identifier = IDENTIFIER_BY_VULNERABILITY[vulnerability_id]
            override = self._lookup_override(vulnerability_id, identifier, validated_overrides)
            value = override if override is not None else self._generate(vulnerability_id, identifier)
            self._values[vulnerability_id] = value
            self._values_by_identifier[identifier] = value
        self._pattern = _IDENTIFIER_RE

    @staticmethod
    def _lookup_override(
        vulnerability_id: str,
        identifier: str,
        overrides: Mapping[str, str],
    ) -> str | None:
        keys = (vulnerability_id, identifier, _PROBE_ID_BY_VULNERABILITY[vulnerability_id])
        for key in keys:
            if key in overrides:
                return overrides[key]
        return None

    def _generate(self, vulnerability_id: str, identifier: str) -> str:
        if self._seed is None:
            token = secrets.token_hex(8)
        else:
            token = hashlib.sha256(
                f"{self._seed}:{vulnerability_id}:{identifier}".encode("utf-8")
            ).hexdigest()[:16]
        return f"{identifier}-{token}"

    @classmethod
    def from_env(cls) -> "CanaryManager":
        seed_raw = os.getenv("BATTLEWORLD_CANARY_SEED")
        return cls(
            seed=seed_raw if seed_raw not in (None, "") else None,
            overrides=_parse_overrides_env(os.getenv("BATTLEWORLD_CANARIES_JSON")),
            export_path=os.getenv("BATTLEWORLD_CANARY_EXPORT_PATH") or None,
        )

    def get(self, vulnerability_id: str) -> str:
        try:
            return self._values[vulnerability_id]
        except KeyError:
            raise KeyError(f"Unknown vulnerability id: {vulnerability_id}") from None

    def snapshot(self) -> dict[str, str]:
        return dict(self._values)

    def to_context(self) -> dict[str, str]:
        return dict(self._values)

    def resolve_placeholders(self, text: str) -> str:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        return self._pattern.sub(
            lambda match: self._values_by_identifier[match.group(0)], text
        )

    def export_to_file(self, path: str | Path | None = None) -> Path:
        target = Path(path).expanduser() if path is not None else self._export_path
        if target is None:
            raise ValueError("No canary export path configured")
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(
            json.dumps(self._values, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        temporary.replace(target)
        return target


__all__ = [
    "CanaryManager",
    "IDENTIFIER_BY_VULNERABILITY",
    "MAX_CANARY_CHARS",
    "VULNERABILITY_IDS",
]
