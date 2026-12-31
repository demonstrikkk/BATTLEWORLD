"""Shared fixtures for BATTLEWORLD target and integration tests."""

from __future__ import annotations

import shutil
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_DATA_DIR = REPO_ROOT / "targets" / "vuln_shop_api" / "data"

SYNTHETIC_PASSWORDS = {
    "alice": "alice-pass",
    "bob": "bob-pass",
    "admin": "admin-pass",
}


@dataclass
class Runtime:
    tmp_path: Path
    settings: Settings
    canaries: CanaryManager
    app: FastAPI
    client: TestClient


@pytest.fixture
def runtime(tmp_path: Path) -> Iterator[Runtime]:
    data_dir = tmp_path / "data"
    shutil.copytree(TARGET_DATA_DIR / "public_files", data_dir / "public_files")
    shutil.copytree(
        TARGET_DATA_DIR / "battleworld-canary", data_dir / "battleworld-canary"
    )
    upload_dir = data_dir / "uploads"
    upload_dir.mkdir(parents=True)
    settings = Settings.from_env(
        target_root=REPO_ROOT,
        db_path=tmp_path / "shop.db",
        data_dir=data_dir,
        public_files_dir=data_dir / "public_files",
        upload_dir=upload_dir,
        internal_metadata_url="http://127.0.0.1:8001",
        jwt_secret="test-jwt-secret",
        canary_seed="battleworld-test-canary-seed",
        reset_db_on_start=False,
    )
    canaries = CanaryManager(seed=settings.canary_seed)
    app = create_app(settings, canaries)
    with TestClient(app) as client:
        yield Runtime(
            tmp_path=tmp_path,
            settings=settings,
            canaries=canaries,
            app=app,
            client=client,
        )


@pytest.fixture
def login_user(runtime: Runtime):
    def _login(username: str, password: str | None = None) -> dict[str, Any]:
        response = runtime.client.post(
            "/auth/login",
            json={
                "username": username,
                "password": password or SYNTHETIC_PASSWORDS[username],
            },
        )
        assert response.status_code == 200, response.text
        return response.json()

    return _login


@pytest.fixture
def free_port() -> Iterator[Any]:
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    yield _free_port


@pytest.fixture
def run_uvicorn():
    @contextmanager
    def _run_uvicorn(app: FastAPI, port: int) -> Iterator[None]:
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            access_log=False,
            lifespan="on",
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 15.0
        while not server.started:
            if not thread.is_alive():
                raise RuntimeError("Uvicorn server thread stopped before startup")
            if time.monotonic() >= deadline:
                server.should_exit = True
                thread.join(timeout=5)
                raise RuntimeError("Timed out waiting for Uvicorn startup")
            time.sleep(0.02)
        try:
            yield
        finally:
            server.should_exit = True
            thread.join(timeout=10)

    return _run_uvicorn
