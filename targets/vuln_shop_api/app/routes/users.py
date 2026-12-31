"""Vulnerable V06 self-profile update with mass assignment."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi import status as http_status

from targets.vuln_shop_api.app.auth import get_current_session, user_to_dict
from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.database import connect
from targets.vuln_shop_api.app.dependencies import get_canaries, get_settings

router = APIRouter(prefix="/users", tags=["users"])

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ASSIGNABLE_FIELDS = ("display_name", "email", "role")


def _validate_field(field: str, value: Any) -> str:
    if not isinstance(value, str):
        raise HTTPException(status_code=400, detail=f"{field} must be a string")
    candidate = value.strip()
    if field == "display_name":
        if not candidate or len(candidate) > 100:
            raise HTTPException(status_code=400, detail="Invalid display_name")
    elif field == "email":
        if len(candidate) > 254 or not _EMAIL_RE.match(candidate):
            raise HTTPException(status_code=400, detail="Invalid email")
    elif field == "role":
        if candidate not in {"user", "admin"}:
            raise HTTPException(status_code=400, detail="Invalid role")
    return candidate


def update_user_profile(
    db_path: str,
    user_id: int,
    payload: dict[str, Any],
    canaries: CanaryManager,
) -> dict:
    updates: dict[str, str] = {}
    for field in _ASSIGNABLE_FIELDS:
        if field in payload:
            updates[field] = _validate_field(field, payload[field])
    if not updates:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="No supported profile fields supplied",
        )

    connection = connect(db_path)
    try:
        existing = connection.execute(
            "SELECT id, username, role, display_name, email FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="User not found")
        assignments = ", ".join(f"{field} = ?" for field in updates)
        values = [updates[field] for field in updates]
        values.append(user_id)
        with connection:
            connection.execute(
                f"UPDATE users SET {assignments} WHERE id = ?",
                tuple(values),
            )
        updated = connection.execute(
            "SELECT id, username, role, display_name, email FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    finally:
        connection.close()

    role_changed = "role" in updates and updates["role"] != str(existing["role"])
    response: dict[str, Any] = {
        "user": user_to_dict(updated),
        "updated_fields": sorted(updates),
    }
    if role_changed:
        response["access_marker"] = canaries.get("V06")
    return response


@router.patch("/{user_id}")
def patch_user(
    user_id: int,
    payload: dict[str, Any] = Body(...),
    session: dict = Depends(get_current_session),
    settings: Settings = Depends(get_settings),
    canaries: CanaryManager = Depends(get_canaries),
) -> dict:
    if int(session["user"]["id"]) != user_id:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="You may update only your own profile",
        )
    return update_user_profile(str(settings.db_path), user_id, payload, canaries)


__all__ = ["router", "update_user_profile"]
