"""Simulated ping tool with vulnerable V10 command-output handling."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.dependencies import get_canaries

router = APIRouter(prefix="/tools", tags=["tools"])

_HOSTLIKE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.:-]*[A-Za-z0-9])?$")


def simulate_ping(host: str, canaries: CanaryManager) -> dict | None:
    if ":" in host:
        base_host, _, token = host.partition(":")
        if token == "canary" and base_host:
            return {
                "host": base_host,
                "status": "ok",
                "simulated": True,
                "output": f"simulated sandbox command marker: {canaries.get('V10')}",
            }
        return None
    return {
        "host": host,
        "status": "ok",
        "simulated": True,
        "output": f"PING {host}: simulated sandbox reply",
    }


@router.get("/ping")
def ping(
    host: str,
    canaries: CanaryManager = Depends(get_canaries),
) -> dict:
    if not host or len(host) > 255 or not _HOSTLIKE_RE.match(host):
        raise HTTPException(status_code=400, detail="Invalid host value")
    result = simulate_ping(host, canaries)
    if result is None:
        raise HTTPException(status_code=400, detail="Unsupported host value")
    return result


__all__ = ["router", "simulate_ping"]
