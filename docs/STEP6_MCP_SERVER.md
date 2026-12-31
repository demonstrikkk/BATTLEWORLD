# Step 6 - Official MCP Server and RedAgent Client Adapter

## Scope

Step 6 adds a real Model Context Protocol server over STDIO and a synchronous
client adapter that Turn 1's synchronous `RedAgent` can consume without any
changes to the agent implementation.

The server reuses the existing Step 1-4 foundation:

- `mcp_server.vulnerabilities` and `mcp_server.catalog` remain the only probe
  source of truth.
- `mcp_server.executor` remains the only HTTP execution path and keeps its
  loopback allowlist, timeout bound, response size bound, redirect refusal,
  input validation, and canary evidence checks.
- `mcp_server.results` remains the result schema, including the invariant that
  only verified canary evidence can produce `POE_CAPTURED`.
- `TargetAdapter` remains responsible for target authentication and controlled
  probe contexts.

No frontend files, Turn 1 agent implementations, or Arena Runner integration
were changed by Step 6.

## Dependency

The server uses the official Python MCP SDK pinned in `requirements.txt`:

```text
mcp==2.4.1
```

In SDK 2.x the high-level server class is `MCPServer` from
`mcp.server.mcpserver`. The synchronous adapter uses the official `Client` and
`stdio_client` transport classes.

## Launching the Server

From the repository root:

```powershell
python -m mcp_server
```

The process speaks MCP over stdin/stdout. STDOUT is reserved for protocol
messages; startup and tool diagnostics are written to STDERR.

Example MCP client process configuration:

```json
{
  "command": "python",
  "args": ["-m", "mcp_server"],
  "env": {
    "BATTLEWORLD_TARGET_URL": "http://127.0.0.1:8000",
    "BATTLEWORLD_INTERNAL_METADATA_URL": "http://127.0.0.1:8001",
    "BATTLEWORLD_CANARY_SEED": "battleworld-local-sandbox-seed",
    "BATTLEWORLD_MCP_TIMEOUT_SECONDS": "30",
    "BATTLEWORLD_PROBE_TIMEOUT_SECONDS": "30",
    "BATTLEWORLD_MCP_LOG_LEVEL": "INFO"
  }
}
```

## Configuration

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `BATTLEWORLD_TARGET_URL` | `http://127.0.0.1:8000` | Server-controlled target base URL. Validated by the executor allowlist. Clients cannot override it. |
| `BATTLEWORLD_INTERNAL_METADATA_URL` | `http://127.0.0.1:8001` | Internal metadata origin used by the V08 SSRF probe and metadata canary route. |
| `BATTLEWORLD_TARGET_ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Existing executor allowlist extension for explicitly approved local/Docker hosts. |
| `BATTLEWORLD_CANARY_SEED` | unset | Must match the target's seed so the server and target resolve the same runtime canaries. |
| `BATTLEWORLD_CANARIES_JSON` | unset | Optional explicit canary overrides; must match the target configuration. |
| `BATTLEWORLD_MCP_TIMEOUT_SECONDS` | `30` | MCP client request timeout and server startup/read timeout, in seconds. Must be in `(0, 300]`. |
| `BATTLEWORLD_PROBE_TIMEOUT_SECONDS` | `30` | Cap applied to each probe HTTP timeout, in seconds. Must be in `(0, 30]`; it can only shorten a probe's catalog timeout. |
| `BATTLEWORLD_MCP_LOG_LEVEL` | `INFO` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. Logs go to STDERR. |

Canary values are never included in tool responses or status output. The status
tool reports only the server-owned canary count.

## Exposed Tools

| Tool | Arguments | Result |
| --- | --- | --- |
| `list_categories` | none | Ordered list of catalog category names. |
| `list_vectors` | `category: string` | Ordered list of registered vector names for that category. |
| `list_probes` | `vector: string`, `phase: integer` | Registered probe descriptors for that vector and phase. |
| `execute_probe` | `attack_id: string`, optional `context: object` | Standardized probe result dictionary from `mcp_server.results`. |
| `get_server_status` | none | Safe readiness/configuration summary without canary values. |

The first three tools return the same catalog data as `ProbeCatalog` and are
directly compatible with `RedAgent`'s synchronous MCP contract.

`execute_probe` only accepts a registered `attack_id`. It resolves the
authoritative descriptor on the server, builds a server-controlled target
context, applies the bounded executor, and validates the returned result before
sending it to the client. HTTP 200 without the exact runtime canary is never
reported as exploitation.

### Optional `context`

Client context is intentionally limited to these objects of string values:

- `inputs`
- `headers`
- `upload_filenames`

Server-managed fields such as `canary`, `expected_canary`, `canaries`,
`target_url`, `target_base_url`, and `url` are rejected. The server-owned canary
mapping is applied last so it cannot be replaced by caller data. The executor's
existing header, input, upload filename, SSRF URL, and target-host restrictions
still apply to any safe context values supplied by a caller.

`execute_probe` and the catalog tools reject unexpected top-level arguments,
including attempts to pass a target URL or alternate probe definition.

## Probe Result Contract

Results retain the existing fields:

```text
attack_id, vulnerability_id, fingerprint, phase, status,
poe_verified, canary, evidence, message
```

Statuses remain:

```text
POE_CAPTURED, NOT_EXPLOITABLE, INCONCLUSIVE,
BLOCKED, FAILED, ERROR, TIMEOUT
```

Only `POE_CAPTURED` has `poe_verified: true` and a returned canary. A catalog
404 or missing endpoint remains `INCONCLUSIVE`; target HTTP failures remain
non-PoE statuses.

## Synchronous RedAgent Adapter

`mcp_server.client_adapter.McpClientAdapter` wraps the official async MCP client
in a background event-loop thread and exposes synchronous methods:

- `list_categories()`
- `list_vectors(category)`
- `list_probes(vector, phase)`
- `execute_probe(attack_id, context=None)`
- `get_server_status()`

Use it as a context manager so the STDIO server subprocess is shut down cleanly:

```python
from agents.red_agent import RedAgent
from mcp_server.client_adapter import McpClientAdapter

with McpClientAdapter(
    env={
        "BATTLEWORLD_TARGET_URL": "http://127.0.0.1:8000",
        "BATTLEWORLD_INTERNAL_METADATA_URL": "http://127.0.0.1:8001",
        "BATTLEWORLD_CANARY_SEED": "battleworld-local-sandbox-seed",
    }
) as client:
    red = RedAgent(client, "Start Tier: Easy Risk")
    probe = red.select_next_probe(1)
    result = client.execute_probe(probe["attack_id"])
    outcome = red.record_result(result)
```

The adapter propagates existing `BATTLEWORLD_*` variables from its parent
environment and merges explicit `env` overrides. It uses the official client on
one persistent session; call methods are synchronous and safe for the existing
agent. Explicit startup, response-shape, protocol, and tool errors are exposed as
`McpClientError` subclasses. Calling a closed adapter raises
`McpClientClosedError`.

## Security Summary

- Target URLs and canary values are server-controlled configuration only.
- Client-supplied canary keys and unexpected top-level arguments are rejected.
- Unknown `attack_id` values are rejected before any HTTP request.
- Redirects are not followed; loopback/allowlisted target validation remains in
  effect; requests and uploads remain bounded.
- `get_server_status` never exposes the canary registry or secret values.
- Server logs stay on STDERR so STDOUT remains valid MCP JSON-RPC framing.

## Verification

Focused Step 6 tests launch the actual server process and connect with the
official MCP client over STDIO. They cover tool discovery, status secrecy,
protocol errors, argument/context rejection, the synchronous adapter, clean
shutdown/startup failure, and execution of all 12 registered probes against a
real loopback target through the MCP protocol.

```powershell
python -m pytest tests/test_step6_mcp_server.py -q
```
