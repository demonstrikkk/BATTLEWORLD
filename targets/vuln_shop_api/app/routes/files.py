"""Public file reads and vulnerable V05 relative path traversal."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status as http_status
from fastapi.responses import PlainTextResponse

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.dependencies import get_canaries, get_settings

router = APIRouter(prefix="/files", tags=["files"])


def resolve_requested_file(public_files_dir: Path, data_dir: Path, name: str) -> Path:
    candidate = (public_files_dir / name).resolve()
    data_root = data_dir.resolve()
    if not candidate.is_relative_to(data_root):
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="File not found",
        )
    if not candidate.is_file():
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="File not found",
        )
    return candidate


@router.get("")
def read_file(
    name: str = Query(min_length=1, max_length=256),
    settings: Settings = Depends(get_settings),
    canaries: CanaryManager = Depends(get_canaries),
) -> PlainTextResponse:
    path = resolve_requested_file(
        settings.public_files_dir, settings.data_dir, name
    )
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="File not found",
        ) from None
    return PlainTextResponse(canaries.resolve_placeholders(content))


__all__ = ["resolve_requested_file", "router"]
