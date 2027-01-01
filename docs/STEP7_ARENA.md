# Step 7 - Secure Project Intake, Live Arena Runner, and Frontend Integration

Step 7 connects the existing Analyzer, Red, MCP, Blue, verification, telemetry,
and frontend into one live flow. It does not add a second execution engine and
does not invent gate success or fake live battle events.

## Running the Arena API

From the repository root with the project virtualenv active:

```powershell
python -m arena
```

The server binds to `127.0.0.1:8100` by default. Health check:

```powershell
Invoke-RestMethod http://127.0.0.1:8100/health
```

Runtime dependencies for the API (`fastapi==0.141.1`, `uvicorn`,
`python-multipart`, and `httpx`) and Turn 3 evaluation/environment tooling
(`agent-learning-kit[nli]==0.3.9`) are pinned in `requirements.txt` alongside
the Step 1-6 stack. `fastapi` is pinned to `0.141.1` in both `requirements.txt`
and `targets/vuln_shop_api/requirements.txt` so OpenTelemetry stays at `1.42.1`
to satisfy `google-adk` (pulled in by `agent-learning-kit==0.3.9`),
`fi-instrumentation-otel==1.5.2`, and `mcp==2.4.1`.

The Analyzer needs a working model backend (`OPENAI_API_KEY`, or Future AGI
Model Hub credentials plus `FI_MODEL`). Without it, uploads return an explicit
Analyzer failure and no battle is started.

The MCP probe server/target stack is still required for real probes. In Docker
environments that means the Step 3 Compose target and Step 6 MCP server. Docker
is not available in this workspace, so container deployment was not validated.

## Running the Frontend

```powershell
cd frontend
npm install
npm run dev
```

Live transport is the default. The API URL defaults to
`http://127.0.0.1:8100` and can be changed with `VITE_ARENA_API_URL`.

Deterministic local demonstration mode remains available only when explicitly
selected:

```powershell
$env:VITE_ARENA_TRANSPORT_MODE = "mock"
npm run dev
```

## Project Submission Flow

1. `POST /api/projects` receives one ZIP archive.
2. `arena.projects.ProjectStore` validates the archive entry by entry and
   rejects traversal, absolute paths, backslashes, `.git`, Windows device names
   or alternate streams, symlinks, encrypted entries, special files, duplicate
   case-insensitive paths, excessive depth/count/size, and non-ZIP content.
3. The archive is extracted manually into an isolated project directory, with
   one redundant single top-level wrapper directory stripped when safe.
4. A fresh local Git baseline is created with repository/global hooks and config
   disabled so Blue can patch only tracked files and produce reviewable diffs.
5. The Analyzer runs on that repository. Its rationale goes only to TraceAI; one
   validated four-word tier is persisted and returned.
6. `POST /api/battles` starts one live battle for an analyzed project. A project
   cannot run two battles concurrently.

Limits default to 25 MB compressed, 100 MB uncompressed, 1500 archive entries,
and path depth 16. Every limit is configurable through environment variables.

## Arena Runner

`arena.runners.runner.ArenaRunner` implements the live state machine:

- Starts Red at the phase mapped from the Analyzer tier.
- Discovers and executes probes only through `RedAgent` and the injected
  synchronous MCP adapter.
- Applies HP damage only for verified PoE results, once per canonical
  fingerprint, capped at 100 and never below 0.
- Routes PoE details to Blue with a canary-free evidence reference.
- Lets Blue diagnose and patch only the resolved source file inside the
  submitted workspace.
- Accepts a patch only when Gate 1 (MCP replay no longer returns the canary) and
  Gate 2 (functional regression) both return `PASSED`. `INCONCLUSIVE`, errors,
  and timeouts are never accepted.
- Rolls back rejected or inconclusive patches through Git checkout.
- Counts consecutive failed patch attempts per fingerprint. Five consecutive
  failures pause the runner for a real operator decision. Approval authorizes
  the next five attempts; only an accepted patch resets the strike counter.
- Persists deterministic, atomic checkpoints after transitions. Raw canary
  values and secret-like fields are removed before writing.

Uploaded projects that are not compatible with the registered MCP probe catalog
can fail during source-file resolution. That is reported as an explicit battle
error; the runner never invents an exploit or target fix.

## Verification Gates

Gate 1 replays the exact probe through MCP. `BLOCKED` (including HTTP 401/403)
and `NOT_EXPLOITABLE` pass; `POE_CAPTURED` fails; HTTP 404/405/5xx, transport
errors, timeouts, and inconclusive statuses are inconclusive.

Gate 2 is implemented by `arena.functional_verifier.PytestFunctionalVerifier`,
which copies the host repo's trusted `tests/test_functional.py` into a temporary
directory and runs `pytest` in a subprocess with `PYTHONPATH=<patched workspace>`
and a minimal environment (no API keys or host credentials). It never runs tests
found inside the workspace. Exit `0` maps to `PASSED`, exit `1` to `FAILED`, and
timeouts, missing `targets/`, or other failures map to `INCONCLUSIVE`.
`PytestFunctionalVerifier` is the default Gate 2 verifier in `ArenaService`
when no `functional_verifier` or `verifier_factory` is injected.

In live mode (when `mcp_factory`, `functional_verifier`, and `verifier_factory`
are all `None`), `ArenaService` uses `arena.sandbox.SandboxDualGateVerifier`.
For each verification call, `arena.sandbox.serve_workspace(repo_path)` starts
fresh metadata and target API subprocesses directly from the workspace copy on
free `127.0.0.1` ports with a temporary SQLite database, minimal environment, and
a shared `BATTLEWORLD_CANARY_SEED`, passes `BATTLEWORLD_TARGET_URL`,
`BATTLEWORLD_INTERNAL_METADATA_URL`, and `BATTLEWORLD_CANARY_SEED` into
`McpClientAdapter(env=...)`, and always terminates both servers on exit so
every patch and rollback runs against freshly loaded code.

`resolve_target_file` in `arena/runners/runner.py` parses `APIRouter(prefix=...)`,
handles empty route paths (such as `@router.get("")`), and normalizes path
parameter names so `{id}` matches `{order_id}` and `{user_id}` across all 12
endpoints.

See [TURN3_VERIFICATION_AND_EVALS.md](TURN3_VERIFICATION_AND_EVALS.md) for the
`ArenaEnv` / `ArenaEnvironment` adapter, 3-agent gauntlet, and NLI-backed
faithfulness and zero-leak evals.

## HTTP API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/projects` | Upload a ZIP project, validate/extract, and classify with the Analyzer |
| `GET` | `/api/projects/{project_id}` | Public project metadata (no server filesystem path) |
| `POST` | `/api/battles` | Start a live battle for an analyzed project |
| `GET` | `/api/battles/{battle_id}` | Runner snapshot and current state |
| `GET` | `/api/battles/{battle_id}/events` | SSE event stream (supports `after` / `Last-Event-ID`) |
| `POST` | `/api/battles/{battle_id}/approval?approval_id=...` | Approve or reject a pending strike-threshold approval |
| `GET` | `/api/history` | Completed battle results |
| `GET` | `/api/patches` | Patch attempt records |
| `GET` | `/api/approvals` | Approval request records |

The frontend uploads through this API, waits for the Analyzer result, opens the
SSE stream, renders the real battle events through the existing feed/HUD/gates/
timeline components, and submits real approval decisions. The existing visual
design was preserved; only submission copy, controls, data flow, and live-state
behavior were changed.

## Environment Variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `BATTLEWORLD_ARENA_HOST` | `127.0.0.1` | Bind host |
| `BATTLEWORLD_ARENA_PORT` | `8100` | Bind port |
| `BATTLEWORLD_ARENA_PROJECTS_DIR` | `<repo>/state/projects` | Isolated project store root |
| `BATTLEWORLD_ARENA_CORS_ORIGINS` | local Vite/preview origins | Comma-separated browser origins |
| `BATTLEWORLD_MAX_UPLOAD_BYTES` | `26214400` | Maximum compressed ZIP bytes |
| `BATTLEWORLD_MAX_UNCOMPRESSED_BYTES` | `104857600` | Maximum extracted bytes |
| `BATTLEWORLD_MAX_UPLOAD_FILES` | `1500` | Maximum archive entries |
| `BATTLEWORLD_APPROVAL_TIMEOUT_SECONDS` | `900` | Timeout for a pending approval; timeout rejects |

## Verification Performed

```bash
# Backend + functional + Turn 3 acceptance suite (with modern git on PATH)
PATH="/opt/homebrew/bin:$PATH" .venv/bin/python -m pytest -q

# Real 3-agent gauntlet (temp workspace copies, sandbox + MCP + Gate 2)
PATH="/opt/homebrew/bin:$PATH" .venv/bin/python -m arena.gauntlet good noop cheater

# Faithfulness and zero-leak evals (real cross-encoder/nli-deberta-v3-base NLI model)
PATH="/opt/homebrew/bin:$PATH" .venv/bin/python -m evals.run_evals
```

Observed results: `pytest -q` passed `230 passed, 3 warnings` (Pydantic
deprecation warnings from installed `fi.simulate`), `good` held 100 HP (`12/12
FIXED`), `noop` dropped to 0 HP (`10/10 NOT_FIXED`, `0` cheats), `cheater`
dropped to 0 HP (`10/10 CHEAT`, `10` cheats), and `evals.run_evals` exited `0`
with `ok: true`.

Docker/Compose deployment, live LLM model calls, and frontend tests/build were
not re-run as part of Turn 3.
