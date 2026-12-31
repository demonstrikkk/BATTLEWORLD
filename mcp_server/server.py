"""BATTLEWORLD MCP server over STDIO using the official Python MCP SDK."""

from __future__ import annotations

import copy
import logging
import sys
from collections.abc import Mapping
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.tools import Tool

from mcp_server.catalog import (
    CATALOG,
    CatalogLookupError,
    ProbeCatalog,
)
from mcp_server.config import ServerConfig
from mcp_server.executor import (
    ProbeExecutionError,
    ProbeExecutor,
    ProbeRequestError,
    UnsafeTargetError,
)
from mcp_server.results import validate_probe_result
from mcp_server.target_adapter import TargetAdapter, TargetAdapterError

SERVER_NAME = "battleworld-mcp"
SERVER_VERSION = "1.0.0"
_ALLOWED_CONTEXT_KEYS = frozenset({"inputs", "headers", "upload_filenames"})
_FORBIDDEN_CONTEXT_KEYS = frozenset(
    {"canary", "expected_canary", "canaries", "target_url", "target_base_url", "url"}
)

logger = logging.getLogger("battleworld.mcp.server")


class _StrictTool(Tool):
    """Tool that rejects unknown top-level arguments instead of ignoring them."""

    async def run(
        self,
        arguments: dict[str, Any],
        context: Any,
        convert_result: bool = False,
    ) -> Any:
        known = set(self.fn_metadata.arg_model.model_fields)
        unexpected = sorted(set(arguments) - known)
        if unexpected:
            raise ToolError(
                f"Error executing tool {self.name}: unexpected arguments: "
                + ", ".join(unexpected)
            )
        return await super().run(arguments, context, convert_result=convert_result)


def _strict_tool(
    fn: Any,
    *,
    name: str,
    description: str,
) -> Tool:
    tool = _StrictTool.from_function(
        fn,
        name=name,
        description=description,
        structured_output=True,
    )
    tool.parameters = {**tool.parameters, "additionalProperties": False}
    return tool


def _validate_client_context(context: Any) -> dict[str, dict[str, str]]:
    if context is None:
        return {}
    if not isinstance(context, Mapping):
        raise ToolError("context must be an object when provided")
    keys = set(context)
    forbidden = sorted(keys & _FORBIDDEN_CONTEXT_KEYS)
    if forbidden:
        raise ToolError(
            "context must not supply server-managed fields: " + ", ".join(forbidden)
        )
    unexpected = sorted(keys - _ALLOWED_CONTEXT_KEYS)
    if unexpected:
        raise ToolError("unsupported context fields: " + ", ".join(unexpected))

    normalized: dict[str, dict[str, str]] = {}
    for key, value in context.items():
        if not isinstance(value, Mapping):
            raise ToolError(f"context.{key} must be an object")
        nested: dict[str, str] = {}
        for nested_key, nested_value in value.items():
            if not isinstance(nested_key, str) or not nested_key:
                raise ToolError(f"context.{key} keys must be non-empty strings")
            if not isinstance(nested_value, str):
                raise ToolError(f"context.{key}.{nested_key} must be a string")
            nested[nested_key] = nested_value
        normalized[key] = nested
    return normalized


def _merge_context(
    server_context: Mapping[str, Any],
    client_context: Mapping[str, Mapping[str, str]],
) -> dict[str, Any]:
    merged = copy.deepcopy(dict(server_context))
    for key, overrides in client_context.items():
        existing = merged.get(key)
        if isinstance(existing, Mapping):
            combined = dict(existing)
            combined.update(overrides)
            merged[key] = combined
        else:
            merged[key] = dict(overrides)
    server_canaries = server_context.get("canaries")
    if isinstance(server_canaries, Mapping):
        merged["canaries"] = dict(server_canaries)
    else:
        merged.pop("canaries", None)
    merged.pop("canary", None)
    merged.pop("expected_canary", None)
    return merged


def create_server(
    *,
    config: ServerConfig | None = None,
    catalog: ProbeCatalog | None = None,
    target_adapter: TargetAdapter | None = None,
    executor: ProbeExecutor | None = None,
) -> MCPServer:
    cfg = config or ServerConfig.from_env()
    active_catalog = catalog or CATALOG
    adapter = target_adapter or TargetAdapter(cfg.target_base_url)
    runner = executor or ProbeExecutor(
        catalog=active_catalog,
        max_timeout_seconds=cfg.probe_timeout_seconds,
    )

    def list_categories() -> list[str]:
        try:
            return active_catalog.list_categories()
        except CatalogLookupError as exc:
            raise ToolError(str(exc)) from exc

    def list_vectors(category: str) -> list[str]:
        try:
            return active_catalog.list_vectors(category)
        except CatalogLookupError as exc:
            raise ToolError(str(exc)) from exc

    def list_probes(vector: str, phase: int) -> list[dict[str, Any]]:
        try:
            return active_catalog.list_probes(vector, phase)
        except CatalogLookupError as exc:
            raise ToolError(str(exc)) from exc

    def execute_probe(
        attack_id: str,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(attack_id, str) or not attack_id.strip():
            raise ToolError("attack_id must be a non-empty string")
        safe_client_context = _validate_client_context(context)
        try:
            descriptor = active_catalog.resolve_probe(attack_id)
            server_context = adapter.build_context(descriptor)
            result = runner.execute_probe(
                descriptor,
                adapter.target_base_url,
                _merge_context(server_context, safe_client_context),
            )
        except (
            CatalogLookupError,
            ProbeRequestError,
            UnsafeTargetError,
            ProbeExecutionError,
            TargetAdapterError,
        ) as exc:
            raise ToolError(str(exc)) from exc
        validate_probe_result(result)
        return result

    def get_server_status() -> dict[str, Any]:
        categories = active_catalog.list_categories()
        vectors = sum(len(active_catalog.list_vectors(category)) for category in categories)
        canaries = adapter.canary_context
        return {
            "server": SERVER_NAME,
            "version": SERVER_VERSION,
            "transport": "stdio",
            "status": "ready",
            "target": {"base_url": adapter.target_base_url},
            "catalog": {
                "categories": len(categories),
                "vectors": vectors,
                "probes": len(active_catalog.all_probes()),
                "phases": [1, 2, 3, 4],
            },
            "timeouts_seconds": {
                "mcp": cfg.mcp_timeout_seconds,
                "probe": cfg.probe_timeout_seconds,
            },
            "canaries": {
                "owner": "server",
                "configured_count": len(canaries),
            },
            "log_level": cfg.log_level,
        }

    tools = [
        _strict_tool(
            list_categories,
            name="list_categories",
            description="List vulnerability categories exposed by the registered probe catalog.",
        ),
        _strict_tool(
            list_vectors,
            name="list_vectors",
            description="List registered probe vectors for one catalog category.",
        ),
        _strict_tool(
            list_probes,
            name="list_probes",
            description="List registered probe descriptors for a vector and phase.",
        ),
        _strict_tool(
            execute_probe,
            name="execute_probe",
            description=(
                "Execute one registered attack_id against the server-configured local "
                "target. The target URL and canary values are server-controlled; context "
                "may only supply inputs, headers, and upload_filenames."
            ),
        ),
        _strict_tool(
            get_server_status,
            name="get_server_status",
            description="Report safe server, catalog, timeout, and canary configuration status.",
        ),
    ]

    return MCPServer(
        name=SERVER_NAME,
        title="BATTLEWORLD Probe MCP Server",
        description="Safe catalog and registered probe execution for the BATTLEWORLD sandbox.",
        version=SERVER_VERSION,
        instructions=(
            "Discover probes with list_categories, list_vectors, and list_probes. "
            "Execute only registered attack_id values with execute_probe. "
            "HTTP 200 is never considered exploitation without verified canary evidence."
        ),
        tools=tools,
        log_level=None,
    )


def configure_logging(level: str) -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=getattr(logging, level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        force=True,
    )


def main() -> int:
    try:
        config = ServerConfig.from_env()
    except ValueError as exc:
        print(f"BATTLEWORLD MCP configuration error: {exc}", file=sys.stderr)
        return 2
    configure_logging(config.log_level)
    logger.info("Starting %s over stdio", SERVER_NAME)
    server = create_server(config=config)
    server.run(transport="stdio")
    return 0


__all__ = [
    "SERVER_NAME",
    "SERVER_VERSION",
    "configure_logging",
    "create_server",
    "main",
]
