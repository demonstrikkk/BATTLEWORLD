"""Vulnerable V03 debug configuration endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.dependencies import get_canaries

router = APIRouter(tags=["debug"])


def build_debug_config(canaries: CanaryManager) -> dict:
    return {
        "environment": "development",
        "debug": True,
        "feature_flags": {"checkout": True, "recommendations": True},
        "internal": {
            "database": "sqlite",
            "build": "battleworld-sandbox",
            "telemetry_marker": canaries.get("V03"),
        },
    }


@router.get("/debug/config")
def debug_config(canaries: CanaryManager = Depends(get_canaries)) -> dict:
    return build_debug_config(canaries)


__all__ = ["build_debug_config", "router"]
