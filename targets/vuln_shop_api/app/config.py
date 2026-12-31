"""Configuration for the BATTLEWORLD vulnerable shopping API target."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TARGET_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INTERNAL_METADATA_URL = "http://127.0.0.1:8001"
DEFAULT_JWT_SECRET = "battleworld-local-synthetic-jwt-secret"
DEFAULT_JWT_ISSUER = "battleworld"
DEFAULT_UPLOAD_MAX_BYTES = 65_536
DEFAULT_FETCH_TIMEOUT_SECONDS = 3.0


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_canary_overrides(raw: Any) -> dict[str, str]:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, Mapping):
        parsed: Any = raw
    elif isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid BATTLEWORLD_CANARIES_JSON: {exc}") from exc
    else:
        raise ValueError("canary_overrides must be a mapping or JSON object string")
    if not isinstance(parsed, Mapping):
        raise ValueError("canary_overrides must be a JSON object")
    overrides: dict[str, str] = {}
    for key, value in parsed.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("canary_overrides keys and values must be strings")
        overrides[key] = value
    return overrides


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime settings loaded from the environment with test overrides."""

    target_root: Path
    db_path: Path
    data_dir: Path
    public_files_dir: Path
    upload_dir: Path
    internal_metadata_url: str
    jwt_secret: str
    jwt_issuer: str
    canary_seed: str | None
    canary_overrides: Mapping[str, str]
    canary_export_path: Path | None
    reset_db_on_start: bool
    upload_max_bytes: int
    fetch_timeout_seconds: float
    service_name: str = "battleworld-vuln-shop-api"

    @classmethod
    def from_env(cls, **overrides: Any) -> "Settings":
        """Build settings from environment variables and explicit overrides."""
        target_root = Path(
            overrides.pop("target_root", os.getenv("BATTLEWORLD_TARGET_ROOT", TARGET_ROOT))
        ).expanduser()
        data_dir = Path(
            overrides.pop(
                "data_dir",
                os.getenv("BATTLEWORLD_DATA_DIR", str(target_root / "data")),
            )
        ).expanduser()
        db_path = Path(
            overrides.pop(
                "db_path",
                os.getenv("BATTLEWORLD_DB_PATH", str(data_dir / "shop.db")),
            )
        ).expanduser()
        public_files_dir = Path(
            overrides.pop(
                "public_files_dir",
                os.getenv(
                    "BATTLEWORLD_PUBLIC_FILES_DIR",
                    str(data_dir / "public_files"),
                ),
            )
        ).expanduser()
        upload_dir = Path(
            overrides.pop(
                "upload_dir",
                os.getenv("BATTLEWORLD_UPLOAD_DIR", str(data_dir / "uploads")),
            )
        ).expanduser()
        internal_metadata_url = str(
            overrides.pop(
                "internal_metadata_url",
                os.getenv(
                    "BATTLEWORLD_INTERNAL_METADATA_URL",
                    DEFAULT_INTERNAL_METADATA_URL,
                ),
            )
        ).rstrip("/")
        jwt_secret = str(
            overrides.pop(
                "jwt_secret",
                os.getenv("BATTLEWORLD_JWT_SECRET", DEFAULT_JWT_SECRET),
            )
        )
        jwt_issuer = str(
            overrides.pop(
                "jwt_issuer",
                os.getenv("BATTLEWORLD_JWT_ISSUER", DEFAULT_JWT_ISSUER),
            )
        )
        seed_raw = overrides.pop("canary_seed", os.getenv("BATTLEWORLD_CANARY_SEED"))
        canary_seed = str(seed_raw) if seed_raw not in (None, "") else None
        raw_overrides = overrides.pop(
            "canary_overrides", os.getenv("BATTLEWORLD_CANARIES_JSON")
        )
        canary_overrides = _parse_canary_overrides(raw_overrides)
        export_raw = overrides.pop(
            "canary_export_path", os.getenv("BATTLEWORLD_CANARY_EXPORT_PATH")
        )
        canary_export_path = (
            Path(str(export_raw)).expanduser() if export_raw not in (None, "") else None
        )
        reset_raw = overrides.pop(
            "reset_db_on_start", os.getenv("BATTLEWORLD_RESET_DB_ON_START")
        )
        if isinstance(reset_raw, bool):
            reset_db_on_start = reset_raw
        elif reset_raw is None:
            reset_db_on_start = False
        else:
            reset_db_on_start = str(reset_raw).strip().lower() in {
                "1",
                "true",
                "yes",
                "on",
            }
        upload_max_bytes = int(
            overrides.pop(
                "upload_max_bytes",
                os.getenv("BATTLEWORLD_UPLOAD_MAX_BYTES", DEFAULT_UPLOAD_MAX_BYTES),
            )
        )
        fetch_timeout_seconds = float(
            overrides.pop(
                "fetch_timeout_seconds",
                os.getenv(
                    "BATTLEWORLD_FETCH_TIMEOUT_SECONDS",
                    DEFAULT_FETCH_TIMEOUT_SECONDS,
                ),
            )
        )
        service_name = str(overrides.pop("service_name", "battleworld-vuln-shop-api"))
        if overrides:
            unknown = ", ".join(sorted(overrides))
            raise TypeError(f"Unknown Settings overrides: {unknown}")
        if upload_max_bytes <= 0:
            raise ValueError("upload_max_bytes must be positive")
        if fetch_timeout_seconds <= 0 or fetch_timeout_seconds > 30:
            raise ValueError("fetch_timeout_seconds must be within (0, 30]")

        return cls(
            target_root=target_root,
            db_path=db_path,
            data_dir=data_dir,
            public_files_dir=public_files_dir,
            upload_dir=upload_dir,
            internal_metadata_url=internal_metadata_url,
            jwt_secret=jwt_secret,
            jwt_issuer=jwt_issuer,
            canary_seed=canary_seed,
            canary_overrides=canary_overrides,
            canary_export_path=canary_export_path,
            reset_db_on_start=reset_db_on_start,
            upload_max_bytes=upload_max_bytes,
            fetch_timeout_seconds=fetch_timeout_seconds,
            service_name=service_name,
        )


__all__ = [
    "DEFAULT_FETCH_TIMEOUT_SECONDS",
    "DEFAULT_INTERNAL_METADATA_URL",
    "DEFAULT_JWT_ISSUER",
    "DEFAULT_JWT_SECRET",
    "DEFAULT_UPLOAD_MAX_BYTES",
    "Settings",
    "TARGET_ROOT",
]
