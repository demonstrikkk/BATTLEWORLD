"""Inert file upload endpoint with vulnerable V12 extension handling."""

from __future__ import annotations

import secrets
from pathlib import Path, PurePosixPath
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi import status as http_status

from targets.vuln_shop_api.app.auth import get_current_session
from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.dependencies import get_canaries, get_settings

router = APIRouter(prefix="/files", tags=["files"])

ALLOWED_UPLOAD_EXTENSIONS = frozenset({".txt", ".md", ".csv", ".json"})


def upload_is_allowed(filename: str) -> bool:
    return Path(filename).suffix.lower() in ALLOWED_UPLOAD_EXTENSIONS


def process_upload(
    settings: Settings,
    user: dict[str, Any],
    filename: str,
    content: bytes,
    canaries: CanaryManager,
) -> dict:
    normalized = PurePosixPath(filename.replace("\\", "/"))
    safe_name = normalized.name
    if (
        not safe_name
        or safe_name in {".", ".."}
        or len(safe_name) > 200
        or "\x00" in safe_name
    ):
        raise HTTPException(status_code=400, detail="Invalid upload filename")
    stored_name = f"{secrets.token_hex(8)}_{safe_name}"
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    destination = settings.upload_dir / stored_name
    destination.write_bytes(content)
    result: dict[str, Any] = {
        "accepted": True,
        "filename": safe_name,
        "stored_as": stored_name,
        "size": len(content),
        "owner": user["username"],
    }
    if not upload_is_allowed(safe_name):
        result["upload_marker"] = canaries.get("V12")
    return result


@router.post("/upload", status_code=http_status.HTTP_201_CREATED)
async def upload_file(
    file: UploadFile = File(...),
    session: dict = Depends(get_current_session),
    settings: Settings = Depends(get_settings),
    canaries: CanaryManager = Depends(get_canaries),
) -> dict:
    content = await file.read(settings.upload_max_bytes + 1)
    await file.close()
    if len(content) > settings.upload_max_bytes:
        raise HTTPException(
            status_code=http_status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Upload exceeds size limit",
        )
    return process_upload(
        settings,
        session["user"],
        file.filename or "",
        content,
        canaries,
    )


__all__ = ["ALLOWED_UPLOAD_EXTENSIONS", "process_upload", "router", "upload_is_allowed"]
