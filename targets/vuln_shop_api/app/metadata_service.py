"""Isolated internal metadata service used by the V08 SSRF simulation."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

from targets.vuln_shop_api.app.canaries import CanaryManager


def create_metadata_app(canaries: CanaryManager | None = None) -> FastAPI:
    manager = canaries or CanaryManager.from_env()
    app = FastAPI(
        title="BATTLEWORLD Internal Metadata",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.canaries = manager

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "battleworld-internal-metadata"}

    @app.get("/public/catalog")
    def public_catalog() -> dict:
        return {
            "store": "Battleworld Supply Depot",
            "currency": "USD",
            "categories": ["apparel", "accessories", "electronics"],
        }

    @app.get(
        "/__battleworld__/internal/canary/V08",
        response_class=PlainTextResponse,
    )
    def internal_canary() -> PlainTextResponse:
        return PlainTextResponse(manager.get("V08"))

    @app.get("/{path:path}")
    def not_found(path: str) -> dict:
        raise HTTPException(status_code=404, detail="Metadata path not found")

    return app


app = create_metadata_app()


__all__ = ["app", "create_metadata_app"]
