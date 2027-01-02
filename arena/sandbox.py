"""Local loopback sandbox that serves a patched workspace copy for Gate 1 replay."""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib import error as urlerror
from urllib import request as urlrequest

from arena.functional_verifier import PytestFunctionalVerifier
from arena.verifier import (
    DualGateVerifier,
    FunctionalVerifier,
    GATE_FAILED,
    GATE_INCONCLUSIVE,
    GATE_PASSED,
    GateResult,
    VerificationResult,
)
from mcp_server.client_adapter import McpClientAdapter, McpClientClosedError

DEFAULT_STARTUP_TIMEOUT_SECONDS = 20.0
DEFAULT_SHUTDOWN_TIMEOUT_SECONDS = 5.0
DEFAULT_JWT_SECRET = "battleworld-sandbox-jwt-secret"
DEFAULT_JWT_ISSUER = "battleworld"

_SAFE_ENV_KEYS = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMROOT",
    "WINDIR",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)


class SandboxError(RuntimeError):
    """Raised when a workspace sandbox fails to start or validate."""


@dataclass(frozen=True, slots=True)
class SandboxHandle:
    """Endpoints and MCP environment variables for a running workspace sandbox."""

    url: str
    metadata_url: str
    env: dict[str, str]
    workspace: Path
    canary_seed: str


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _minimal_env(workspace: Path, extra: dict[str, str]) -> dict[str, str]:
    """Build a minimal subprocess env with no host API keys or credentials."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env["PYTHONPATH"] = str(workspace)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(extra)
    return env


def _read_tail(path: Path, limit: int = 800) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    if len(text) <= limit:
        return text
    return text[-limit:]


def _wait_for_health(
    url: str,
    process: subprocess.Popen[bytes],
    log_path: Path,
    timeout_seconds: float,
    label: str,
) -> None:
    opener = urlrequest.build_opener(urlrequest.ProxyHandler({}))
    health_url = f"{url.rstrip('/')}/health"
    deadline = time.monotonic() + timeout_seconds
    last_error = ""
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = _read_tail(log_path)
            raise SandboxError(
                f"{label} exited early with code {process.returncode}"
                + (f": {tail}" if tail else "")
            )
        try:
            with opener.open(health_url, timeout=1.0) as response:
                status = int(getattr(response, "status", response.getcode()))
                if status == 200:
                    return
                last_error = f"HTTP {status}"
        except (urlerror.URLError, TimeoutError, OSError, ValueError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        time.sleep(0.05)
    tail = _read_tail(log_path)
    raise SandboxError(
        f"Timed out waiting for {label} health check ({last_error})"
        + (f": {tail}" if tail else "")
    )


def _stop_process(process: subprocess.Popen[bytes] | None) -> None:
    if process is None:
        return
    if process.poll() is None:
        try:
            process.terminate()
            process.wait(timeout=DEFAULT_SHUTDOWN_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                process.wait(timeout=DEFAULT_SHUTDOWN_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                pass
        except OSError:
            pass


def _prepare_data_dir(workspace: Path, temp_path: Path) -> Path:
    source_data = workspace / "targets" / "vuln_shop_api" / "data"
    if not source_data.is_dir():
        raise SandboxError(f"Workspace is missing target data directory: {source_data}")
    data_dir = temp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    for subdir in ("public_files", "battleworld-canary"):
        src = source_data / subdir
        if src.is_dir():
            shutil.copytree(src, data_dir / subdir)
        else:
            (data_dir / subdir).mkdir(parents=True, exist_ok=True)
    (data_dir / "uploads").mkdir(parents=True, exist_ok=True)
    return data_dir


@contextmanager
def serve_workspace(
    repo_path: str | Path,
    *,
    canary_seed: str | None = None,
    startup_timeout_seconds: float = DEFAULT_STARTUP_TIMEOUT_SECONDS,
) -> Iterator[SandboxHandle]:
    """Start the target API and metadata service from ``repo_path`` on free loopback ports.

    Security boundary note: subprocesses run patched workspace code with a
    minimal environment (no API keys or host credentials). This is not OS-level
    isolation, so only trusted projects should be served.
    """
    workspace = Path(repo_path).expanduser().resolve()
    if not workspace.is_dir():
        raise SandboxError(f"Workspace does not exist: {workspace}")
    if not (workspace / "targets" / "vuln_shop_api" / "app" / "main.py").is_file():
        raise SandboxError(f"Workspace is missing targets/vuln_shop_api/app/main.py: {workspace}")
    if not (workspace / "targets" / "vuln_shop_api" / "app" / "metadata_service.py").is_file():
        raise SandboxError(
            f"Workspace is missing targets/vuln_shop_api/app/metadata_service.py: {workspace}"
        )
    if not (workspace / "mcp_server").is_dir():
        raise SandboxError(f"Workspace is missing mcp_server/ (imported by target): {workspace}")

    seed = canary_seed or secrets.token_hex(16)
    metadata_port = _free_port()
    api_port = _free_port()
    while api_port == metadata_port:
        api_port = _free_port()
    metadata_url = f"http://127.0.0.1:{metadata_port}"
    api_url = f"http://127.0.0.1:{api_port}"

    metadata_proc: subprocess.Popen[bytes] | None = None
    api_proc: subprocess.Popen[bytes] | None = None

    with tempfile.TemporaryDirectory(prefix="battleworld-sandbox-") as temp_dir:
        temp_path = Path(temp_dir)
        data_dir = _prepare_data_dir(workspace, temp_path)
        db_path = temp_path / "shop.db"
        metadata_log = temp_path / "metadata.log"
        api_log = temp_path / "api.log"

        metadata_env = _minimal_env(
            workspace,
            {
                "BATTLEWORLD_CANARY_SEED": seed,
            },
        )
        api_env = _minimal_env(
            workspace,
            {
                "BATTLEWORLD_TARGET_ROOT": str(workspace / "targets" / "vuln_shop_api"),
                "BATTLEWORLD_DATA_DIR": str(data_dir),
                "BATTLEWORLD_DB_PATH": str(db_path),
                "BATTLEWORLD_PUBLIC_FILES_DIR": str(data_dir / "public_files"),
                "BATTLEWORLD_UPLOAD_DIR": str(data_dir / "uploads"),
                "BATTLEWORLD_INTERNAL_METADATA_URL": metadata_url,
                "BATTLEWORLD_JWT_SECRET": DEFAULT_JWT_SECRET,
                "BATTLEWORLD_JWT_ISSUER": DEFAULT_JWT_ISSUER,
                "BATTLEWORLD_CANARY_SEED": seed,
                "BATTLEWORLD_RESET_DB_ON_START": "0",
            },
        )
        mcp_env = {
            "BATTLEWORLD_TARGET_URL": api_url,
            "BATTLEWORLD_INTERNAL_METADATA_URL": metadata_url,
            "BATTLEWORLD_CANARY_SEED": seed,
        }

        try:
            with metadata_log.open("wb") as meta_fh, api_log.open("wb") as api_fh:
                metadata_proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "targets.vuln_shop_api.app.metadata_service:app",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(metadata_port),
                        "--log-level",
                        "error",
                        "--no-access-log",
                    ],
                    cwd=str(workspace),
                    env=metadata_env,
                    stdout=meta_fh,
                    stderr=meta_fh,
                    shell=False,
                )
                _wait_for_health(
                    metadata_url,
                    metadata_proc,
                    metadata_log,
                    startup_timeout_seconds,
                    "metadata service",
                )

                api_proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "targets.vuln_shop_api.app.main:app",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(api_port),
                        "--log-level",
                        "error",
                        "--no-access-log",
                    ],
                    cwd=str(workspace),
                    env=api_env,
                    stdout=api_fh,
                    stderr=api_fh,
                    shell=False,
                )
                _wait_for_health(
                    api_url,
                    api_proc,
                    api_log,
                    startup_timeout_seconds,
                    "target API",
                )

            yield SandboxHandle(
                url=api_url,
                metadata_url=metadata_url,
                env=mcp_env,
                workspace=workspace,
                canary_seed=seed,
            )
        finally:
            _stop_process(api_proc)
            _stop_process(metadata_proc)


class SandboxDualGateVerifier:
    """Replays Gate 1 against a fresh sandbox of ``repo_path`` and runs Gate 2."""

    def __init__(
        self,
        *,
        functional_verifier: FunctionalVerifier | None = None,
        startup_timeout_seconds: float = DEFAULT_STARTUP_TIMEOUT_SECONDS,
        mcp_timeout_seconds: float = 30.0,
        canary_seed: str | None = None,
    ) -> None:
        self._functional = functional_verifier or PytestFunctionalVerifier()
        self._startup_timeout_seconds = float(startup_timeout_seconds)
        self._mcp_timeout_seconds = float(mcp_timeout_seconds)
        self._canary_seed = canary_seed

    def verify_security(self, repo_path: Path, attack_id: str) -> GateResult:
        if not isinstance(attack_id, str) or not attack_id.strip():
            return GateResult(GATE_INCONCLUSIVE, "Gate 1 requires a registered attack_id.")
        try:
            with serve_workspace(
                repo_path,
                canary_seed=self._canary_seed,
                startup_timeout_seconds=self._startup_timeout_seconds,
            ) as box:
                with McpClientAdapter(
                    env=box.env,
                    timeout_seconds=self._mcp_timeout_seconds,
                    startup_timeout_seconds=self._mcp_timeout_seconds,
                ) as mcp:
                    return DualGateVerifier(
                        mcp_client=mcp,
                        functional_verifier=self._functional,
                    ).verify_security(attack_id)
        except Exception as exc:
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 1 sandbox replay could not execute for {attack_id}: {type(exc).__name__}: {exc}",
            )

    def verify_functional(
        self,
        *,
        repo_path: Path,
        vulnerability_id: str,
        attack_id: str,
        patch_diff: str,
    ) -> GateResult:
        try:
            result = self._functional.verify(
                repo_path=repo_path,
                vulnerability_id=vulnerability_id,
                attack_id=attack_id,
                patch_diff=patch_diff,
            )
        except Exception as exc:
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 2 functional verifier failed to run: {type(exc).__name__}: {exc}",
            )
        if not isinstance(result, GateResult):
            return GateResult(GATE_INCONCLUSIVE, "Gate 2 verifier returned an invalid result.")
        if result.status not in {GATE_PASSED, GATE_FAILED, GATE_INCONCLUSIVE}:
            return GateResult(GATE_INCONCLUSIVE, "Gate 2 verifier returned an unknown status.")
        if not isinstance(result.detail, str) or not result.detail.strip():
            return GateResult(result.status, "Gate 2 verifier returned no detail.")
        return result

    def verify(
        self,
        *,
        repo_path: Path,
        vulnerability_id: str,
        attack_id: str,
        patch_diff: str,
    ) -> VerificationResult:
        security = self.verify_security(repo_path, attack_id)
        functional = self.verify_functional(
            repo_path=repo_path,
            vulnerability_id=vulnerability_id,
            attack_id=attack_id,
            patch_diff=patch_diff,
        )
        return VerificationResult(security=security, functional=functional)


class SandboxMcpClient:
    """Lazy per-battle MCP client backed by ``serve_workspace(repo_path)``.

    Starts the target API, metadata service, and MCP server on the first tool
    call so constructing the runner has no side effects, and tears down all
    subprocesses cleanly in :meth:`close`.
    """

    def __init__(
        self,
        repo_path: str | Path,
        *,
        startup_timeout_seconds: float = DEFAULT_STARTUP_TIMEOUT_SECONDS,
        mcp_timeout_seconds: float = 30.0,
        canary_seed: str | None = None,
    ) -> None:
        self._repo_path = Path(repo_path)
        self._startup_timeout_seconds = float(startup_timeout_seconds)
        self._mcp_timeout_seconds = float(mcp_timeout_seconds)
        self._canary_seed = canary_seed
        self._lock = threading.Lock()
        self._stack: ExitStack | None = None
        self._mcp: McpClientAdapter | None = None
        self._box: SandboxHandle | None = None
        self._closed = False

    def __enter__(self) -> "SandboxMcpClient":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def start(self) -> "SandboxMcpClient":
        self._ensure_mcp()
        return self

    def _ensure_mcp(self) -> McpClientAdapter:
        with self._lock:
            if self._closed:
                raise McpClientClosedError("Sandbox MCP client is closed")
            if self._mcp is not None:
                return self._mcp
            stack = ExitStack()
            try:
                box = stack.enter_context(
                    serve_workspace(
                        self._repo_path,
                        canary_seed=self._canary_seed,
                        startup_timeout_seconds=self._startup_timeout_seconds,
                    )
                )
                mcp = stack.enter_context(
                    McpClientAdapter(
                        env=box.env,
                        timeout_seconds=self._mcp_timeout_seconds,
                        startup_timeout_seconds=self._mcp_timeout_seconds,
                    )
                )
            except Exception:
                stack.close()
                raise
            self._stack = stack
            self._box = box
            self._mcp = mcp
            return mcp

    def close(self) -> None:
        with self._lock:
            self._closed = True
            stack = self._stack
            self._stack = None
            self._mcp = None
            self._box = None
        if stack is not None:
            stack.close()

    def list_categories(self) -> list[str]:
        return self._ensure_mcp().list_categories()

    def list_vectors(self, category: str) -> list[str]:
        return self._ensure_mcp().list_vectors(category)

    def list_probes(self, vector: str, phase: int) -> list[dict[str, Any]]:
        return self._ensure_mcp().list_probes(vector, phase)

    def execute_probe(
        self,
        attack_id: str,
        context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._ensure_mcp().execute_probe(attack_id, context)

    def get_server_status(self) -> dict[str, Any]:
        return self._ensure_mcp().get_server_status()


__all__ = [
    "DEFAULT_SHUTDOWN_TIMEOUT_SECONDS",
    "DEFAULT_STARTUP_TIMEOUT_SECONDS",
    "SandboxDualGateVerifier",
    "SandboxError",
    "SandboxHandle",
    "SandboxMcpClient",
    "serve_workspace",
]
