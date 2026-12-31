"""Vulnerable V09 account email change endpoint without enforced CSRF."""

from __future__ import annotations

import hmac
import re
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi import status as http_status

from targets.vuln_shop_api.app.auth import get_current_session, user_to_dict
from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.database import connect
from targets.vuln_shop_api.app.dependencies import get_canaries, get_settings

router = APIRouter(prefix="/account", tags=["account"])

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _valid_email(value: str) -> bool:
    candidate = value.strip()
    return 0 < len(candidate) <= 254 and bool(_EMAIL_RE.match(candidate))


def apply_email_change(
    session: dict[str, Any],
    email: str,
    csrf_candidate: str | None,
    db_path: str,
    canaries: CanaryManager,
) -> dict:
    csrf_valid = (
        isinstance(csrf_candidate, str)
        and bool(csrf_candidate)
        and hmac.compare_digest(csrf_candidate, str(session["csrf_token"]))
    )
    user_id = int(session["user"]["id"])
    connection = connect(db_path)
    try:
        with connection:
            connection.execute(
                "UPDATE users SET email = ? WHERE id = ?",
                (email, user_id),
            )
        row = connection.execute(
            "SELECT id, username, role, display_name, email FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    finally:
        connection.close()
    result: dict[str, Any] = {
        "message": "Email updated",
        "user": user_to_dict(row),
        "csrf_valid": csrf_valid,
    }
    if not csrf_valid:
        result["csrf_marker"] = canaries.get("V09")
    return result


@router.post("/email")
def change_email(
    request: Request,
    email: str = Form(...),
    csrf_token: str | None = Form(default=None),
    session: dict = Depends(get_current_session),
    settings: Settings = Depends(get_settings),
    canaries: CanaryManager = Depends(get_canaries),
) -> dict:
    if not _valid_email(email):
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="Invalid email address",
        )
    candidate = csrf_token or request.headers.get("x-csrf-token")
    return apply_email_change(
        session,
        email.strip(),
        candidate,
        str(settings.db_path),
        canaries,
    )


__all__ = ["apply_email_change", "router"]
