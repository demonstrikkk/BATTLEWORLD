"""FastAPI application entry point for the BATTLEWORLD vulnerable shop target."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.database import initialize_database
from targets.vuln_shop_api.app.routes import (
    account,
    admin,
    assistant,
    auth,
    comments,
    debug,
    fetch,
    files,
    orders,
    products,
    tools,
    uploads,
    users,
)


def create_app(
    settings: Settings | None = None,
    canaries: CanaryManager | None = None,
) -> FastAPI:
    config = settings or Settings.from_env()
    manager = canaries or CanaryManager(
        seed=config.canary_seed,
        overrides=config.canary_overrides,
        export_path=config.canary_export_path,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        initialize_database(config.db_path, reset=config.reset_db_on_start)
        config.upload_dir.mkdir(parents=True, exist_ok=True)
        if config.canary_export_path is not None:
            manager.export_to_file(config.canary_export_path)
        yield

    application = FastAPI(
        title="BATTLEWORLD Vulnerable Shop API",
        description="Controlled deliberately vulnerable shopping target for the arena.",
        version="1.0.0",
        lifespan=lifespan,
    )
    application.state.settings = config
    application.state.canaries = manager

    application.include_router(auth.router)
    application.include_router(products.router)
    application.include_router(comments.router)
    application.include_router(debug.router)
    application.include_router(orders.router)
    application.include_router(files.router)
    application.include_router(users.router)
    application.include_router(admin.router)
    application.include_router(fetch.router)
    application.include_router(account.router)
    application.include_router(tools.router)
    application.include_router(assistant.router)
    application.include_router(uploads.router)

    @application.get("/health", tags=["system"])
    def health() -> dict:
        return {"status": "ok", "service": config.service_name}

    @application.get("/", tags=["system"])
    def root() -> dict:
        return {
            "service": config.service_name,
            "status": "ok",
            "docs": "/docs",
        }

    return application


app = create_app()


__all__ = ["app", "create_app"]
