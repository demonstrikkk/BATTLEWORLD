"""Vulnerable V08 internal fetch endpoint restricted to the sandbox metadata service."""

from __future__ import annotations

import re
from typing import Any
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status as http_status
from fastapi.responses import PlainTextResponse

from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.dependencies import get_settings

router = APIRouter(tags=["fetch"])

MAX_FETCH_BYTES = 65_536
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class _NoRedirectHandler(urlrequest.HTTPRedirectHandler):
    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any
    ) -> None:
        return None


_FETCH_OPENER = urlrequest.build_opener(
    urlrequest.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _origin(parsed: urlparse.SplitResult) -> tuple[str, int] | None:
    if parsed.scheme != "http" or not parsed.hostname:
        return None
    try:
        port = parsed.port or 80
    except ValueError:
        return None
    return parsed.hostname.lower(), port


def validate_fetch_target(url: str, settings: Settings) -> str:
    if (
        not isinstance(url, str)
        or not url
        or len(url) > 2048
        or _CONTROL_CHARS_RE.search(url)
        or any(char.isspace() for char in url)
    ):
        raise HTTPException(status_code=400, detail="Invalid fetch URL")
    parsed = urlparse.urlsplit(url)
    base = urlparse.urlsplit(settings.internal_metadata_url)
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise HTTPException(status_code=400, detail="Invalid fetch URL")
    candidate_origin = _origin(parsed)
    base_origin = _origin(base)
    if candidate_origin is None or base_origin is None or candidate_origin != base_origin:
        raise HTTPException(
            status_code=400,
            detail="Fetch URL must target the controlled internal metadata service",
        )
    path = parsed.path or "/"
    if "\\" in path or any(part == ".." for part in path.split("/")):
        raise HTTPException(status_code=400, detail="Invalid fetch path")
    return urlparse.urlunsplit((base.scheme, base.netloc, path, parsed.query, ""))


def _http_get(url: str, timeout: float) -> str:
    request = urlrequest.Request(
        url,
        headers={
            "Accept": "*/*",
            "User-Agent": "Battleworld-Target-Fetch/1.0",
        },
        method="GET",
    )
    try:
        with _FETCH_OPENER.open(request, timeout=timeout) as response:
            status_code = int(getattr(response, "status", response.getcode()))
            if not 200 <= status_code < 300:
                raise HTTPException(status_code=502, detail="Internal fetch failed")
            body = response.read(MAX_FETCH_BYTES + 1)
    except HTTPException:
        raise
    except urlerror.HTTPError as exc:
        if 300 <= int(exc.code) < 400:
            raise HTTPException(
                status_code=502, detail="Internal fetch redirects are not allowed"
            ) from None
        raise HTTPException(status_code=502, detail="Internal fetch failed") from None
    except (urlerror.URLError, TimeoutError, OSError, ValueError):
        raise HTTPException(status_code=502, detail="Internal fetch failed") from None
    if len(body) > MAX_FETCH_BYTES:
        raise HTTPException(status_code=502, detail="Internal fetch response too large")
    return body.decode("utf-8", errors="replace")


def fetch_internal_resource(url: str, settings: Settings) -> str:
    target_url = validate_fetch_target(url, settings)
    return _http_get(target_url, settings.fetch_timeout_seconds)


@router.get("/fetch", response_class=PlainTextResponse)
def fetch_url(
    url: str = Query(min_length=1, max_length=2048),
    settings: Settings = Depends(get_settings),
) -> PlainTextResponse:
    return PlainTextResponse(fetch_internal_resource(url, settings))


__all__ = [
    "MAX_FETCH_BYTES",
    "fetch_internal_resource",
    "router",
    "validate_fetch_target",
]
