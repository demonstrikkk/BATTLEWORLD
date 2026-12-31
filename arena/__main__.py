"""Run the BATTLEWORLD Arena API with ``python -m arena``."""

from __future__ import annotations

import os

import uvicorn

from arena.api import DEFAULT_HOST, DEFAULT_PORT


def main() -> int:
    host = os.getenv("BATTLEWORLD_ARENA_HOST", DEFAULT_HOST)
    raw_port = os.getenv("BATTLEWORLD_ARENA_PORT", str(DEFAULT_PORT))
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise SystemExit("BATTLEWORLD_ARENA_PORT must be an integer") from exc
    uvicorn.run(
        "arena.api:create_app",
        factory=True,
        host=host,
        port=port,
        log_level=os.getenv("BATTLEWORLD_ARENA_LOG_LEVEL", "info"),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
