"""Synthetic admin JWT endpoint with vulnerable V07 verification."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import status as http_status

from targets.vuln_shop_api.app.auth import extract_bearer_token
from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.dependencies import get_canaries, get_settings
from targets.vuln_shop_api.app.security import decode_jwt_parts, verify_hs256_signature

router = APIRouter(tags=["admin"])


def authenticate_admin_token(
    token: str,
    secret: str,
    *,
    issuer: str = "battleworld",
) -> tuple[dict[str, Any] | None, bool]:
    parts = decode_jwt_parts(token)
    if parts is None:
        return None, False
    header, claims, signing_input, signature = parts
    if claims.get("role") != "admin" or not isinstance(claims.get("sub"), str):
        return None, False
    if claims.get("iss") != issuer:
        return None, False
    if "exp" in claims:
        expires = claims["exp"]
        if not isinstance(expires, (int, float)) or isinstance(expires, bool):
            return None, False
        if expires < time.time():
            return None, False

    algorithm = header.get("alg")
    if isinstance(algorithm, str) and algorithm.strip().lower() == "none":
        return claims, True
    if algorithm != "HS256":
        return None, False
    if not verify_hs256_signature(secret, signing_input, signature):
        return None, False
    return claims, False


@router.get("/admin/profile")
def admin_profile(
    request: Request,
    settings: Settings = Depends(get_settings),
    canaries: CanaryManager = Depends(get_canaries),
) -> dict:
    token = extract_bearer_token(request.headers.get("authorization"))
    if token is None:
        raise HTTPException(
            status_code=http_status.HTTP_401_UNAUTHORIZED,
            detail="Admin bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    claims, accepted_insecurely = authenticate_admin_token(
        token, settings.jwt_secret, issuer=settings.jwt_issuer
    )
    if claims is None:
        raise HTTPException(
            status_code=http_status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    result: dict[str, Any] = {
        "profile": {
            "username": str(claims["sub"]),
            "role": "admin",
            "permissions": ["read", "manage"],
        },
        "verified": not accepted_insecurely,
    }
    if accepted_insecurely:
        result["debug_marker"] = canaries.get("V07")
    return result


__all__ = ["authenticate_admin_token", "router"]
