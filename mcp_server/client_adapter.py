"""Synchronous RedAgent-compatible adapter for the BATTLEWORLD MCP server."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import math
import os
import sys
import threading
from collections.abc import Mapping, Sequence
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp.client import Client
from mcp.client.stdio import StdioServerParameters

from mcp_server.config import (
    DEFAULT_MCP_TIMEOUT_SECONDS,
    MAX_MCP_TIMEOUT_SECONDS,
    MCP_TIMEOUT_ENV,
    resolve_timeout,
)
from mcp_server.results import ResultValidationError, validate_probe_result

REPO_ROOT = Path(__file__).resolve().parents[1]
_SHUTDOWN_GRACE_SECONDS = 5.0


class McpClientError(RuntimeError):
    """Base error for synchronous MCP adapter failures."""


class McpClientStartupError(McpClientError):
    """Raised when the MCP server subprocess cannot initialize."""


class McpClientClosedError(McpClientError):
    """Raised when a closed adapter is used or the connection is unavailable."""


class McpToolError(McpClientError):
    """Raised when an MCP tool reports a controlled execution error."""


class McpResponseError(McpClientError):
    """Raised when an MCP tool response does not match the expected shape."""


def _validated_timeout(value: Any, *, name: str, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number of seconds")
    number = float(value)
    if not math.isfinite(number) or number <= 0 or number > maximum:
        raise ValueError(f"{name} must be within (0, {maximum:g}] seconds")
    return number


def _content_text(result: Any) -> str:
    blocks = getattr(result, "content", None) or []
    parts: list[str] = []
    for block in blocks:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts).strip()


def _decode_tool_result(result: Any, tool_name: str) -> Any:
    if getattr(result, "is_error", False):
        message = _content_text(result) or "tool returned an error"
        raise McpToolError(f"MCP tool {tool_name!r} failed: {message}")

    structured = getattr(result, "structured_content", None)
    if structured is not None:
        if isinstance(structured, Mapping) and set(structured) == {"result"}:
            return structured["result"]
        return structured

    text = _content_text(result)
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


class McpClientAdapter:
    """Synchronous wrapper around the official MCP ``Client`` over STDIO.

    The adapter owns a background event-loop thread and one live MCP session, so
    RedAgent's synchronous discovery methods share a single server subprocess.
    Use it as a context manager or call :meth:`close` explicitly.
    """

    def __init__(
        self,
        *,
        command: str = sys.executable,
        args: Sequence[str] = ("-m", "mcp_server"),
        cwd: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        startup_timeout_seconds: float | None = None,
    ) -> None:
        if env is not None and not isinstance(env, Mapping):
            raise TypeError("env must be a mapping or None")
        self._command = str(command)
        self._args = [str(arg) for arg in args]
        self._cwd = Path(cwd).resolve() if cwd is not None else REPO_ROOT

        server_env = {
            key: value
            for key, value in os.environ.items()
            if key.upper().startswith("BATTLEWORLD_")
        }
        if env is not None:
            for key, value in env.items():
                if not isinstance(key, str) or not key:
                    raise ValueError("environment variable names must be non-empty strings")
                if not isinstance(value, str):
                    raise TypeError(f"environment variable {key!r} must be a string")
                server_env[key] = value
        self._server_env = server_env

        if timeout_seconds is None:
            self._request_timeout_seconds = resolve_timeout(
                server_env,
                MCP_TIMEOUT_ENV,
                DEFAULT_MCP_TIMEOUT_SECONDS,
                MAX_MCP_TIMEOUT_SECONDS,
            )
        else:
            self._request_timeout_seconds = _validated_timeout(
                timeout_seconds,
                name="timeout_seconds",
                maximum=MAX_MCP_TIMEOUT_SECONDS,
            )

        if startup_timeout_seconds is None:
            self._startup_timeout_seconds = self._request_timeout_seconds
        else:
            self._startup_timeout_seconds = _validated_timeout(
                startup_timeout_seconds,
                name="startup_timeout_seconds",
                maximum=MAX_MCP_TIMEOUT_SECONDS,
            )

        self._start_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._client: Client | None = None
        self._startup_error: BaseException | None = None
        self._connected = False
        self._closed = False
        self._stop_requested = False

    def __enter__(self) -> "McpClientAdapter":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def start(self) -> "McpClientAdapter":
        with self._start_lock:
            with self._state_lock:
                if self._closed:
                    raise McpClientClosedError("MCP client adapter is closed")
                if self._thread is not None and self._thread.is_alive():
                    return self
                self._ready.clear()
                self._startup_error = None
                self._connected = False
                self._stop_requested = False
                self._client = None
                self._stop_event = None
                thread = threading.Thread(
                    target=self._thread_main,
                    name="battleworld-mcp-client",
                    daemon=True,
                )
                self._thread = thread
                thread.start()

            if not self._ready.wait(self._startup_timeout_seconds):
                with self._state_lock:
                    self._stop_requested = True
                    loop = self._loop
                    event = self._stop_event
                if loop is not None and loop.is_running():
                    if event is not None:
                        loop.call_soon_threadsafe(event.set)
                raise McpClientStartupError(
                    f"Timed out after {self._startup_timeout_seconds:g}s starting "
                    "the MCP server"
                )

            if self._startup_error is not None:
                error = self._startup_error
                thread.join(timeout=_SHUTDOWN_GRACE_SECONDS)
                with self._state_lock:
                    if self._thread is thread and not thread.is_alive():
                        self._thread = None
                raise McpClientStartupError(
                    f"MCP server failed to start: {error}"
                ) from error
            return self

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        with self._state_lock:
            self._loop = loop
        try:
            loop.run_until_complete(self._serve())
        except BaseException as exc:
            with self._state_lock:
                self._startup_error = exc
                self._connected = False
        finally:
            pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()
            with self._state_lock:
                if self._loop is loop:
                    self._loop = None
                self._client = None
                self._stop_event = None
                self._connected = False
            self._ready.set()

    async def _serve(self) -> None:
        stack = AsyncExitStack()
        stop_event = asyncio.Event()
        with self._state_lock:
            self._stop_event = stop_event
        parameters = StdioServerParameters(
            command=self._command,
            args=self._args,
            env=self._server_env,
            cwd=self._cwd,
        )
        try:
            client = await stack.enter_async_context(
                Client(parameters, read_timeout_seconds=self._request_timeout_seconds)
            )
            with self._state_lock:
                self._client = client
                self._connected = True
                stop_requested = self._stop_requested
            self._ready.set()
            if stop_requested:
                stop_event.set()
            await stop_event.wait()
        finally:
            with self._state_lock:
                self._client = None
                self._connected = False
            await stack.aclose()

    def close(self) -> None:
        with self._state_lock:
            self._closed = True
            self._stop_requested = True
            thread = self._thread
            loop = self._loop
            event = self._stop_event

        if thread is None:
            return
        if loop is not None and loop.is_running() and event is not None:
            loop.call_soon_threadsafe(event.set)
        thread.join(timeout=self._request_timeout_seconds + _SHUTDOWN_GRACE_SECONDS)
        with self._state_lock:
            if self._thread is thread and not thread.is_alive():
                self._thread = None

    def _invoke_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        self.start()
        with self._state_lock:
            loop = self._loop
            client = self._client
            connected = self._connected
        if loop is None or client is None or not connected:
            raise McpClientClosedError("MCP server connection is not available")

        async def invoke() -> Any:
            return await client.call_tool(
                name,
                arguments,
                read_timeout_seconds=self._request_timeout_seconds,
            )

        try:
            future = asyncio.run_coroutine_threadsafe(invoke(), loop)
        except RuntimeError as exc:
            raise McpClientClosedError("MCP server event loop is not running") from exc
        try:
            result = future.result(timeout=self._request_timeout_seconds)
        except concurrent.futures.TimeoutError as exc:
            future.cancel()
            raise McpClientError(
                f"MCP tool {name!r} timed out after {self._request_timeout_seconds:g}s"
            ) from exc
        except McpClientError:
            raise
        except Exception as exc:
            raise McpClientError(f"MCP tool {name!r} failed: {exc}") from exc
        return _decode_tool_result(result, name)

    def list_categories(self) -> list[str]:
        payload = self._invoke_tool("list_categories", {})
        if not isinstance(payload, list) or any(
            not isinstance(item, str) for item in payload
        ):
            raise McpResponseError("list_categories response must be a list of strings")
        return list(payload)

    def list_vectors(self, category: str) -> list[str]:
        if not isinstance(category, str):
            raise TypeError("category must be a string")
        payload = self._invoke_tool("list_vectors", {"category": category})
        if not isinstance(payload, list) or any(
            not isinstance(item, str) for item in payload
        ):
            raise McpResponseError("list_vectors response must be a list of strings")
        return list(payload)

    def list_probes(self, vector: str, phase: int) -> list[dict[str, Any]]:
        if not isinstance(vector, str):
            raise TypeError("vector must be a string")
        payload = self._invoke_tool("list_probes", {"vector": vector, "phase": phase})
        if not isinstance(payload, list) or any(
            not isinstance(item, Mapping) for item in payload
        ):
            raise McpResponseError("list_probes response must be a list of objects")
        return [dict(item) for item in payload]

    def execute_probe(
        self,
        attack_id: str,
        context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(attack_id, str) or not attack_id.strip():
            raise ValueError("attack_id must be a non-empty string")
        arguments: dict[str, Any] = {"attack_id": attack_id}
        if context is not None:
            if not isinstance(context, Mapping):
                raise TypeError("context must be a mapping or None")
            arguments["context"] = dict(context)
        payload = self._invoke_tool("execute_probe", arguments)
        if not isinstance(payload, Mapping):
            raise McpResponseError("execute_probe response must be an object")
        result = dict(payload)
        try:
            validate_probe_result(result)
        except ResultValidationError as exc:
            raise McpResponseError(f"execute_probe returned an invalid result: {exc}") from exc
        return result

    def get_server_status(self) -> dict[str, Any]:
        payload = self._invoke_tool("get_server_status", {})
        if not isinstance(payload, Mapping):
            raise McpResponseError("get_server_status response must be an object")
        return dict(payload)


__all__ = [
    "McpClientAdapter",
    "McpClientClosedError",
    "McpClientError",
    "McpClientStartupError",
    "McpResponseError",
    "McpToolError",
]
