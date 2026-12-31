"""Authentication dependencies for synthetic sandbox sessions."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.database import connect
from targets.vuln_shop_api.app.dependencies import get_settings
from targets.vuln_shop_api.app.security import verify_password


def user_to_dict(row: Any) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "username": str(row["username"]),
        "role": str(row["role"]),
        "display_name": str(row["display_name"]),
        "email": str(row["email"]),
    }


def find_user_by_username(db_path: str, username: str) -> dict[str, Any] | None:
    connection = connect(db_path)
    try:
        row = connection.execute(
            "SELECT id, username, role, display_name, email, password_hash "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        connection.close()
    return dict(row) if row is not None else None


def authenticate_credentials(
    db_path: str, username: str, password: str
) -> dict[str, Any] | None:
    row = find_user_by_username(db_path, username)
    if row is None:
        return None
    if not verify_password(password, str(row["password_hash"])):
        return None
    return {
        "id": int(row["id"]),
        "username": str(row["username"]),
        "role": str(row["role"]),
        "display_name": str(row["display_name"]),
        "email": str(row["email"]),
    }


def create_session(db_path: str, user_id: int) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    created_at = datetime.now(timezone.utc).isoformat()
    connection = connect(db_path)
    try:
        with connection:
            connection.execute(
                "INSERT INTO sessions (token, user_id, csrf_token, created_at) "
                "VALUES (?, ?, ?, ?)",
                (token, user_id, csrf_token, created_at),
            )
    finally:
        connection.close()
    return token, csrf_token


def extract_bearer_token(value: str | None) -> str | None:
    if not value:
        return None
    parts = value.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def get_current_session(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    token = extract_bearer_token(request.headers.get("authorization"))
    if token is None:
        token = request.cookies.get("bw_session")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    connection = connect(settings.db_path)
    try:
        row = connection.execute(
            "SELECT s.token, s.csrf_token, u.id, u.username, u.role, "
            "u.display_name, u.email "
            "FROM sessions AS s JOIN users AS u ON u.id = s.user_id "
            "WHERE s.token = ?",
            (token,),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return {
        "token": str(row["token"]),
        "csrf_token": str(row["csrf_token"]),
        "user": {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "role": str(row["role"]),
            "display_name": str(row["display_name"]),
            "email": str(row["email"]),
        },
    }


def get_current_user(
    session: dict[str, Any] = Depends(get_current_session),
) -> dict[str, Any]:
    return dict(session["user"])


__all__ = [
    "authenticate_credentials",
    "create_session",
    "extract_bearer_token",
    "find_user_by_username",
    "get_current_session",
    "get_current_user",
    "user_to_dict",
]
