"""FastAPI dependencies for settings and runtime canaries."""

from __future__ import annotations

from fastapi import Request

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_canaries(request: Request) -> CanaryManager:
    return request.app.state.canaries


__all__ = ["get_canaries", "get_settings"]
