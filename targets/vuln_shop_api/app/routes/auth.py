"""Synthetic login and session endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response, status

from targets.vuln_shop_api.app.auth import (
    authenticate_credentials,
    create_session,
    get_current_session,
)
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.dependencies import get_settings
from targets.vuln_shop_api.app.models import LoginRequest

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login")
def login(
    payload: LoginRequest,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict:
    user = authenticate_credentials(
        str(settings.db_path), payload.username, payload.password
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    token, csrf_token = create_session(str(settings.db_path), user["id"])
    response.set_cookie(
        "bw_session",
        token,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
        "user": user,
    }


@router.get("/me")
def me(session: dict = Depends(get_current_session)) -> dict:
    return {"user": session["user"]}


__all__ = ["router"]
