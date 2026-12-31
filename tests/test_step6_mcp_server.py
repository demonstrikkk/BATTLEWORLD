"""Step 6 tests: real MCP server over STDIO and synchronous RedAgent adapter."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters

from agents.red_agent import PHASE_TIERS, RedAgent
from mcp_server.catalog import CATALOG
from mcp_server.client_adapter import (
    McpClientAdapter,
    McpClientClosedError,
    McpClientStartupError,
    McpToolError,
)
from mcp_server.results import STATUS_POE_CAPTURED, validate_probe_result
from mcp_server.vulnerabilities import VULNERABILITIES
from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.main import create_app
from targets.vuln_shop_api.app.metadata_service import create_metadata_app

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_DATA_DIR = REPO_ROOT / "targets" / "vuln_shop_api" / "data"
EXPECTED_TOOLS = [
    "list_categories",
    "list_vectors",
    "list_probes",
    "execute_probe",
    "get_server_status",
]


def _server_env(**overrides: str) -> dict[str, str]:
    env = {
        "BATTLEWORLD_TARGET_URL": "http://127.0.0.1:65530",
        "BATTLEWORLD_CANARY_SEED": "step6-protocol-seed",
        "BATTLEWORLD_CANARIES_JSON": "",
        "BATTLEWORLD_MCP_LOG_LEVEL": "ERROR",
    }
    env.update(overrides)
    return env


def _content_text(result: Any) -> str:
    return "\n".join(
        block.text
        for block in result.content
        if isinstance(getattr(block, "text", None), str)
    )


def _payload(result: Any) -> Any:
    assert not result.is_error, _content_text(result)
    structured = result.structured_content
    if structured is not None:
        if isinstance(structured, dict) and set(structured) == {"result"}:
            return structured["result"]
        return structured
    return json.loads(_content_text(result))


def _run_protocol(env: dict[str, str], scenario: Any) -> Any:
    async def runner() -> Any:
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcp_server"],
            cwd=REPO_ROOT,
            env=env,
        )
        async with Client(parameters) as client:
            return await scenario(client)

    return anyio.run(runner)


def test_real_stdio_protocol_exposes_exact_tools_and_safe_status() -> None:
    secret = "STEP6-SECRET-V01-CANARY-DO-NOT-LEAK"
    env = _server_env(
        BATTLEWORLD_CANARIES_JSON=json.dumps({"V01": secret}),
        BATTLEWORLD_MCP_TIMEOUT_SECONDS="12",
        BATTLEWORLD_PROBE_TIMEOUT_SECONDS="4",
    )

    async def scenario(client: Client) -> None:
        listed = await client.list_tools()
        assert [tool.name for tool in listed.tools] == EXPECTED_TOOLS
        schemas = {tool.name: tool.input_schema for tool in listed.tools}
        assert set(schemas["execute_probe"]["properties"]) == {"attack_id", "context"}
        assert schemas["execute_probe"]["additionalProperties"] is False

        status_result = await client.call_tool("get_server_status", {})
        status = _payload(status_result)
        assert status["status"] == "ready"
        assert status["transport"] == "stdio"
        assert status["target"]["base_url"] == "http://127.0.0.1:65530"
        assert status["catalog"] == {
            "categories": 5,
            "vectors": 12,
            "probes": 12,
            "phases": [1, 2, 3, 4],
        }
        assert status["timeouts_seconds"] == {"mcp": 12.0, "probe": 4.0}
        assert status["canaries"] == {"owner": "server", "configured_count": 12}
        assert secret not in json.dumps(status)

        categories = _payload(await client.call_tool("list_categories", {}))
        assert categories == CATALOG.list_categories()
        vectors = _payload(
            await client.call_tool("list_vectors", {"category": categories[0]})
        )
        assert vectors == CATALOG.list_vectors(categories[0])
        probes = _payload(
            await client.call_tool("list_probes", {"vector": "SQL Injection", "phase": 1})
        )
        assert probes == CATALOG.list_probes("SQL Injection", 1)

        unknown_category = await client.call_tool(
            "list_vectors", {"category": "not-a-real-category"}
        )
        assert unknown_category.is_error
        assert "Unknown category" in _content_text(unknown_category)

        extra_argument = await client.call_tool(
            "execute_probe",
            {"attack_id": "BW-V01-001", "target_url": "https://example.com"},
        )
        assert extra_argument.is_error
        assert "unexpected arguments: target_url" in _content_text(extra_argument)

        fake_probe = await client.call_tool(
            "execute_probe",
            {
                "attack_id": "BW-V01-001",
                "probe": {"endpoint": "/attacker-supplied"},
            },
        )
        assert fake_probe.is_error
        assert "unexpected arguments: probe" in _content_text(fake_probe)

        context_canary = await client.call_tool(
            "execute_probe",
            {
                "attack_id": "BW-V01-001",
                "context": {"container": "x", "canary": "client-controlled"},
            },
        )
        assert context_canary.is_error
        assert "server-managed" in _content_text(context_canary)

    _run_protocol(env, scenario)


def test_sync_adapter_is_redagent_compatible_and_reports_protocol_errors() -> None:
    secret = "STEP6-ADAPTER-SECRET-CANARY"
    env = _server_env(BATTLEWORLD_CANARIES_JSON=json.dumps({"V01": secret}))
    with McpClientAdapter(env=env) as client:
        assert client.list_categories() == CATALOG.list_categories()
        assert client.list_vectors("injection") == CATALOG.list_vectors("injection")
        assert client.list_probes("SQL Injection", 1) == CATALOG.list_probes(
            "SQL Injection", 1
        )
        status = client.get_server_status()
        assert status["status"] == "ready"
        assert secret not in json.dumps(status)

        with pytest.raises(McpToolError, match="Unknown category"):
            client.list_vectors("not-a-real-category")
        with pytest.raises(McpToolError, match="server-managed"):
            client.execute_probe("BW-V01-001", {"canary": "client-controlled"})
        with pytest.raises(McpToolError, match="Unknown probe"):
            client.execute_probe("BW-V99-001")

    with pytest.raises(McpClientClosedError):
        client.list_categories()


def test_sync_adapter_reports_server_startup_failure() -> None:
    adapter = McpClientAdapter(
        command=sys.executable,
        args=["-c", "raise SystemExit(7)"],
        timeout_seconds=5,
        startup_timeout_seconds=5,
    )
    try:
        with pytest.raises(McpClientStartupError):
            adapter.start()
    finally:
        adapter.close()


def test_all_probes_and_red_agent_execute_over_real_mcp_stdio(
    tmp_path: Path, free_port, run_uvicorn
) -> None:
    data_dir = tmp_path / "data"
    shutil.copytree(TARGET_DATA_DIR / "public_files", data_dir / "public_files")
    shutil.copytree(
        TARGET_DATA_DIR / "battleworld-canary", data_dir / "battleworld-canary"
    )
    upload_dir = data_dir / "uploads"
    upload_dir.mkdir(parents=True)

    api_port = free_port()
    metadata_port = free_port()
    while metadata_port == api_port:
        metadata_port = free_port()
    metadata_url = f"http://127.0.0.1:{metadata_port}"
    target_url = f"http://127.0.0.1:{api_port}"
    seed = "step6-real-stdio-integration-seed"

    settings = Settings.from_env(
        target_root=REPO_ROOT,
        db_path=tmp_path / "shop.db",
        data_dir=data_dir,
        public_files_dir=data_dir / "public_files",
        upload_dir=upload_dir,
        internal_metadata_url=metadata_url,
        jwt_secret="step6-integration-jwt-secret",
        canary_seed=seed,
    )
    canaries = CanaryManager(seed=settings.canary_seed)
    metadata_app = create_metadata_app(canaries)
    api_app = create_app(settings, canaries)
    env = _server_env(
        BATTLEWORLD_TARGET_URL=target_url,
        BATTLEWORLD_INTERNAL_METADATA_URL=metadata_url,
        BATTLEWORLD_CANARY_SEED=seed,
        BATTLEWORLD_CANARIES_JSON="",
    )

    with run_uvicorn(metadata_app, metadata_port):
        with run_uvicorn(api_app, api_port):
            with McpClientAdapter(env=env) as client:
                red = RedAgent(client, PHASE_TIERS[1])
                selected = red.select_next_probe(1)
                assert selected is not None
                assert selected["attack_id"] == "BW-V01-001"

                for vulnerability in VULNERABILITIES:
                    attack_id = vulnerability.probe_ids[0]
                    result = client.execute_probe(attack_id)
                    validate_probe_result(result)
                    assert result["status"] == STATUS_POE_CAPTURED, (
                        vulnerability.vulnerability_id,
                        result,
                    )
                    assert result["poe_verified"] is True
                    assert result["attack_id"] == attack_id
                    assert result["vulnerability_id"] == vulnerability.vulnerability_id
                    assert result["phase"] == vulnerability.phase
                    assert result["canary"] == canaries.get(
                        vulnerability.vulnerability_id
                    )
                    if attack_id == selected["attack_id"]:
                        outcome = red.record_result(result)
                        assert outcome["outcome"] == "EXPLOITABLE"
                        assert outcome["poe_verified"] is True
                        assert outcome["poe"]["canary"] == result["canary"]
                        assert outcome["locked_fp"] == selected["fingerprint"]
                        repeated = red.select_next_probe(
                            1, locked_fp=outcome["locked_fp"]
                        )
                        assert repeated is not None
                        assert repeated["attack_id"] == attack_id

    assert list(upload_dir.glob("*_bw-v12-probe.sh"))
