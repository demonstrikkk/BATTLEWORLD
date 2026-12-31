"""Environment-driven configuration for the BATTLEWORLD MCP server and client."""

from __future__ import annotations

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass

TARGET_URL_ENV = "BATTLEWORLD_TARGET_URL"
MCP_TIMEOUT_ENV = "BATTLEWORLD_MCP_TIMEOUT_SECONDS"
PROBE_TIMEOUT_ENV = "BATTLEWORLD_PROBE_TIMEOUT_SECONDS"
LOG_LEVEL_ENV = "BATTLEWORLD_MCP_LOG_LEVEL"

DEFAULT_TARGET_URL = "http://127.0.0.1:8000"
DEFAULT_MCP_TIMEOUT_SECONDS = 30.0
DEFAULT_PROBE_TIMEOUT_SECONDS = 30.0
DEFAULT_LOG_LEVEL = "INFO"

MAX_MCP_TIMEOUT_SECONDS = 300.0
MAX_PROBE_TIMEOUT_SECONDS = 30.0
VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def parse_timeout(
    raw: str | None,
    *,
    name: str,
    default: float,
    maximum: float,
) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a number of seconds") from exc
    if not math.isfinite(value) or value <= 0 or value > maximum:
        raise ValueError(f"{name} must be within (0, {maximum:g}] seconds")
    return value


def resolve_timeout(
    env: Mapping[str, str] | None,
    name: str,
    default: float,
    maximum: float,
) -> float:
    source = os.environ if env is None else env
    return parse_timeout(source.get(name), name=name, default=default, maximum=maximum)


@dataclass(frozen=True, slots=True)
class ServerConfig:
    target_base_url: str
    mcp_timeout_seconds: float
    probe_timeout_seconds: float
    log_level: str

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "ServerConfig":
        source = os.environ if env is None else env
        target = (source.get(TARGET_URL_ENV) or "").strip() or DEFAULT_TARGET_URL
        log_level = (
            (source.get(LOG_LEVEL_ENV) or "").strip().upper() or DEFAULT_LOG_LEVEL
        )
        if log_level not in VALID_LOG_LEVELS:
            raise ValueError(
                f"{LOG_LEVEL_ENV} must be one of {', '.join(VALID_LOG_LEVELS)}"
            )
        return cls(
            target_base_url=target,
            mcp_timeout_seconds=resolve_timeout(
                source,
                MCP_TIMEOUT_ENV,
                DEFAULT_MCP_TIMEOUT_SECONDS,
                MAX_MCP_TIMEOUT_SECONDS,
            ),
            probe_timeout_seconds=resolve_timeout(
                source,
                PROBE_TIMEOUT_ENV,
                DEFAULT_PROBE_TIMEOUT_SECONDS,
                MAX_PROBE_TIMEOUT_SECONDS,
            ),
            log_level=log_level,
        )


__all__ = [
    "DEFAULT_LOG_LEVEL",
    "DEFAULT_MCP_TIMEOUT_SECONDS",
    "DEFAULT_PROBE_TIMEOUT_SECONDS",
    "DEFAULT_TARGET_URL",
    "LOG_LEVEL_ENV",
    "MAX_MCP_TIMEOUT_SECONDS",
    "MAX_PROBE_TIMEOUT_SECONDS",
    "MCP_TIMEOUT_ENV",
    "PROBE_TIMEOUT_ENV",
    "ServerConfig",
    "TARGET_URL_ENV",
    "VALID_LOG_LEVELS",
    "parse_timeout",
    "resolve_timeout",
]
