"""Vulnerable V02 reflected comment preview endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.dependencies import get_canaries

router = APIRouter(prefix="/comments", tags=["comments"])


def render_comment_preview(text: str, canaries: CanaryManager) -> str:
    rendered = canaries.resolve_placeholders(text)
    return f'<div class="comment-preview">{rendered}</div>'


@router.get("/preview", response_class=HTMLResponse)
def preview_comment(
    text: str = Query(min_length=1, max_length=2048),
    canaries: CanaryManager = Depends(get_canaries),
) -> HTMLResponse:
    return HTMLResponse(render_comment_preview(text, canaries))


__all__ = ["render_comment_preview", "router"]
