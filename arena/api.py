"""HTTP API for BATTLEWORLD Step 7 project submission and live battles."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from typing import Any, Literal

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from arena.projects import (
    ProjectIntakeError,
    ProjectNotFoundError,
    ProjectWorkspaceError,
)
from arena.service import ArenaService, ProjectAnalysisError

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8100
DEFAULT_CORS_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
)
_PUBLIC_PROJECT_FIELDS = (
    "project_id",
    "name",
    "original_filename",
    "file_count",
    "files_truncated",
    "created_at",
    "status",
    "tier",
    "analysis_error",
    "analyzed_at",
)
_SSE_POLL_SECONDS = 0.1


class ApprovalDecision(BaseModel):
    decision: Literal["approved", "rejected"]


def _public_project(project: dict[str, Any]) -> dict[str, Any]:
    return {key: project.get(key) for key in _PUBLIC_PROJECT_FIELDS}


def _cors_origins() -> list[str]:
    raw = os.getenv("BATTLEWORLD_ARENA_CORS_ORIGINS")
    if raw is None:
        return list(DEFAULT_CORS_ORIGINS)
    origins = [item.strip() for item in raw.split(",") if item.strip()]
    return origins


def create_app(service: ArenaService | None = None) -> FastAPI:
    """Build the Arena API; tests can inject a configured ArenaService."""
    arena_service = service or ArenaService(manage_tracing=True)
    owns_service = service is None

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        try:
            yield
        finally:
            if owns_service:
                arena_service.close()

    app = FastAPI(
        title="BATTLEWORLD Arena API",
        description=(
            "Secure uploaded-project intake, Analyzer tiering, live Red vs Blue battles, "
            "human approval, and battle archives."
        ),
        version="7.0.0",
        lifespan=lifespan,
    )
    app.state.service = arena_service
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.exception_handler(ProjectIntakeError)
    async def intake_error(_: Request, exc: ProjectIntakeError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(ProjectNotFoundError)
    async def project_not_found(_: Request, exc: ProjectNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(ProjectAnalysisError)
    async def analysis_error(_: Request, exc: ProjectAnalysisError) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content={"detail": str(exc), "project_id": exc.project_id},
        )

    @app.exception_handler(ProjectWorkspaceError)
    async def workspace_error(_: Request, exc: ProjectWorkspaceError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "battleworld-arena"}

    @app.post("/api/projects", status_code=201, tags=["projects"])
    async def submit_project(file: UploadFile = File(...)) -> dict[str, Any]:
        limit = arena_service.store.config.max_archive_bytes
        if limit > 0:
            data = await file.read(limit + 1)
            if len(data) > limit:
                raise ProjectIntakeError(
                    f"Uploaded archive exceeds the {limit}-byte limit"
                )
        else:
            data = await file.read()
        project = await run_in_threadpool(
            arena_service.submit_project,
            file.filename,
            data,
        )
        return _public_project(project)

    @app.get("/api/projects/{project_id}", tags=["projects"])
    async def get_project(project_id: str) -> dict[str, Any]:
        project = await run_in_threadpool(arena_service.get_project, project_id)
        return _public_project(project)

    @app.post("/api/battles", status_code=202, tags=["battles"])
    async def start_battle(payload: dict[str, Any]) -> dict[str, Any]:
        project_id = payload.get("project_id")
        if not isinstance(project_id, str) or not project_id.strip():
            raise ProjectWorkspaceError("project_id is required")
        return await run_in_threadpool(arena_service.start_battle, project_id.strip())

    @app.get("/api/battles/{battle_id}", tags=["battles"])
    async def get_battle(battle_id: str) -> dict[str, Any]:
        try:
            return await run_in_threadpool(arena_service.get_battle, battle_id)
        except KeyError as exc:
            raise ProjectNotFoundError(f"Unknown battle id: {battle_id}") from exc

    @app.get("/api/battles/{battle_id}/events", tags=["battles"])
    async def battle_events(
        battle_id: str,
        request: Request,
        after: int = 0,
    ) -> StreamingResponse:
        try:
            await run_in_threadpool(arena_service.get_battle, battle_id)
        except KeyError as exc:
            raise ProjectNotFoundError(f"Unknown battle id: {battle_id}") from exc

        last_sequence = max(0, after)
        header_after = request.headers.get("last-event-id")
        if header_after and after == 0:
            try:
                last_sequence = max(0, int(header_after))
            except ValueError:
                last_sequence = 0

        async def stream():
            nonlocal last_sequence
            while True:
                pending = await run_in_threadpool(
                    arena_service.get_events,
                    battle_id,
                    last_sequence,
                )
                for event in pending:
                    sequence = int(event.get("sequence") or 0)
                    if sequence <= last_sequence:
                        continue
                    last_sequence = sequence
                    payload = {
                        key: value
                        for key, value in event.items()
                        if key != "_battle_finished"
                    }
                    yield (
                        f"id: {sequence}\n"
                        f"data: {json.dumps(payload, ensure_ascii=False, separators=(',', ':'))}\n\n"
                    )
                finished = await run_in_threadpool(arena_service.is_finished, battle_id)
                if finished and not pending:
                    return
                if await request.is_disconnected():
                    return
                await asyncio.sleep(_SSE_POLL_SECONDS)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/battles/{battle_id}/approval", tags=["battles"])
    async def resolve_approval(
        battle_id: str,
        approval_id: str,
        decision: ApprovalDecision,
    ) -> dict[str, Any]:
        try:
            accepted = await run_in_threadpool(
                arena_service.submit_approval,
                battle_id,
                approval_id,
                decision.decision,
            )
        except KeyError as exc:
            raise ProjectNotFoundError(f"Unknown battle id: {battle_id}") from exc
        if not accepted:
            raise ProjectWorkspaceError(
                "Approval request is unknown, already decided, or no longer pending."
            )
        return {"battle_id": battle_id, "approval_id": approval_id, "accepted": True}

    @app.get("/api/history", tags=["archive"])
    async def history() -> list[dict[str, Any]]:
        return await run_in_threadpool(arena_service.list_history)

    @app.get("/api/patches", tags=["archive"])
    async def patches() -> list[dict[str, Any]]:
        return await run_in_threadpool(arena_service.list_patches)

    @app.get("/api/approvals", tags=["archive"])
    async def approvals() -> list[dict[str, Any]]:
        return await run_in_threadpool(arena_service.list_approvals)

    return app


__all__ = ["DEFAULT_HOST", "DEFAULT_PORT", "create_app"]
