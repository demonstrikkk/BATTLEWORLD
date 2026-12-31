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

Runtime dependencies for the API (`fastapi`, `uvicorn`, `python-multipart`, and
`httpx`) are pinned in `requirements.txt` alongside the Step 1-6 stack.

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

Gate 1 is implemented by replaying the exact probe through MCP. `BLOCKED` and
`NOT_EXPLOITABLE` pass; `POE_CAPTURED` fails; transport errors, timeouts, and
inconclusive statuses are inconclusive.

Gate 2 depends on a `FunctionalVerifier` adapter. The repository has no Rii
regression verifier. The default `UnavailableFunctionalVerifier` returns
`INCONCLUSIVE`, so real production battles will not accept patches until a real
adapter is supplied. Tests inject a fake verifier to exercise acceptance paths.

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

```powershell
# Backend suite
python -m pytest -q

# Frontend tests and production build
cd frontend
npm test
npm run build
```

Docker and container deployment were not available in this environment. Live
E2E validation used the real HTTP API, SSE stream, Arena Runner, RedAgent, Git
workspace, and dual-gate path with fake MCP/Blue/functional-verifier adapters;
no claim is made that a real Docker target or real semantic verifier was
exercised.
