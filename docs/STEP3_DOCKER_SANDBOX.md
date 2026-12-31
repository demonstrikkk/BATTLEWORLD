# BATTLEWORLD Step 3 - Docker Sandbox

Status: packaged and statically validated. The current workstation has Docker
CLI/Compose installed, but the Docker daemon was unavailable during
implementation, so image build and live container health checks remain to be
run on a machine with a running Docker daemon.

Authoritative files:

- `targets/vuln_shop_api/Dockerfile`
- `targets/vuln_shop_api/requirements.txt`
- `docker-compose.yml`
- `.dockerignore`
- `.env.example`
- `tests/test_step3_docker_config.py`

## 1. Services and Network Topology

Compose project name: `battleworld`. Network: private bridge named
`battleworld-sandbox`.

| Service | Command | Host exposure | Internal exposure | Notes |
|---|---|---|---|---|
| `api` | Uvicorn `targets.vuln_shop_api.app.main:app` on port 8000 | `127.0.0.1:8000:8000` only | port 8000 | target app, bind-mounted source, hot reload |
| `bw-internal` | Uvicorn `targets.vuln_shop_api.app.metadata_service:app` on port 8001 | none | `expose: 8001` | V08 metadata origin, `read_only`, `/tmp` tmpfs |

Only the API is reachable from the host, and only on loopback. The metadata
service has no published host port and is reachable only by the API over the
private Compose network at `http://bw-internal:8001`.

Both services share the image `battleworld-vuln-shop-api:local`, built from
`targets/vuln_shop_api/Dockerfile` with repository root as build context. The
`api` service waits for `bw-internal` to become healthy.

## 2. Sandbox Hardening

- Container user: non-root `battleworld` (UID 1000), with a home directory
  created in the image.
- `init: true` on both services for signal/reaping behavior.
- `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]` on both.
- No privileged mode, no host network, no Docker socket mount, no host root
  filesystem mount, no external service dependencies.
- `bw-internal` is `read_only: true` with a bounded `/tmp` tmpfs and no host
  bind mount.
- API is published only to `127.0.0.1`.
- Healthchecks use stdlib Python `urllib` against each service's local
  `/health`; no curl package is required.
- Target image only installs `targets/vuln_shop_api/requirements.txt`; the root
  requirements and `.env` are not copied.
- `.dockerignore` excludes `.git`, `.env*`, local databases, caches, and
  uploaded artifacts. `.gitignore` excludes runtime databases/uploads while
  retaining `.gitkeep`.

The sandbox is a controlled simulation, not a production security boundary. Run
it only on a trusted local workstation.

## 3. Shared Runtime Canaries

Compose supplies the same canary seed and overrides to both services:

```yaml
BATTLEWORLD_CANARY_SEED: ${BATTLEWORLD_CANARY_SEED:-battleworld-local-sandbox-seed}
BATTLEWORLD_CANARIES_JSON: ${BATTLEWORLD_CANARIES_JSON:-}
```

This matters for V08: the API's `/fetch` must contact the metadata service and
receive the same runtime V08 canary that the executor/verifier expects.
Overrides must reach both containers; otherwise an override in one service
would not match the other. `BATTLEWORLD_JWT_SECRET` is also injected as a
synthetic local signing key.

Copy `.env.example` to `.env` only for local configuration and never commit
`.env`. For a verifier run, prefer an explicit non-default per-run
`BATTLEWORLD_CANARY_SEED`, and optionally export generated canaries out of band
with a verifier-owned mechanism. Do not put real credentials in any variable.

The default local seed is public and deterministic. It exists for repeatable
local development and tests, not as a secret.

## 4. Build, Start, and Inspect

Requires Docker Engine or Docker Desktop with the daemon running.

```powershell
# Validate merged Compose configuration without starting containers
docker compose config --quiet

# Build and start in the background
docker compose up --build -d

# Wait for both healthchecks to become healthy
docker compose ps
docker compose logs -f api bw-internal

# Host-side API smoke checks
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/products

# Stop services (bind-mounted data remains)
docker compose down
```

The V08 metadata canary must not be reachable from the host on port 8001. The
API reaches it internally via `http://bw-internal:8001`.

### Database reset and uploads

The API bind-mounts `./targets/vuln_shop_api:/app/targets/vuln_shop_api`, so the
SQLite database and uploads persist on the host under
`targets/vuln_shop_api/data/`. To reseed at API startup:

```powershell
$env:BATTLEWORLD_RESET_DB_ON_START = "1"
docker compose up -d --force-recreate api
$env:BATTLEWORLD_RESET_DB_ON_START = "0"
```

Or reset explicitly from the host with the local Python environment:

```powershell
python -m targets.vuln_shop_api.app.database --reset
```

Remove generated uploads such as `*_bw-v12-probe.sh` between runs. Runtime
databases and uploads are git-ignored.

## 5. Blue Patch Visibility and Reload

The API command runs Uvicorn with:

```text
--reload --reload-dir /app/targets/vuln_shop_api/app
```

The bind mount makes host edits under `targets/vuln_shop_api/` immediately
visible inside the `api` container. Editing a route module under
`targets/vuln_shop_api/app/` triggers Uvicorn reload, so the next probe uses
the patched behavior without rebuilding.

Requirements and caveats for Blue integration:

- The patched target source file must be tracked by Git before
  `BlueAgent.patch()` accepts it. The target files in this repository are
  untracked until the user stages/commits them.
- Patch only the relevant route module (or a Blue-approved supporting file
  under `app/`). Do not patch tests, canary values, registry data, or unrelated
  endpoints to fake a fix.
- Files outside the reload directory (for example Dockerfile, requirements, or
  `mcp_server/`) require an image rebuild or explicit service restart according
  to the runner/verifier design.
- Deleting or adding a new module under `app/` may require a reload/restart;
  Blue's normal one-file edits are watched.
- A failed Gate 2 fix should be reverted by the verifier/Blue flow; Compose does
  not automatically revert source patches.
- The API container uses the bind-mounted code instead of the image's copied
  code. `bw-internal` uses the image's read-only copy.

## 6. Static Verification and Known Limitation

`tests/test_step3_docker_config.py` verifies:

- exact services, loopback-only API publication, no metadata host port;
- shared canary seed/overrides, healthchecks, non-root/read-only settings,
  dropped capabilities, no privileged/Docker socket/host-root mounts;
- bind mount and Uvicorn reload flags;
- target requirements and non-root Dockerfile;
- ignore rules for Git and Docker build context;
- target runtime source has no process/shell execution calls (`subprocess`,
  `os.system`, `eval`/`exec`, `shell=True`).

Run static checks:

```powershell
docker compose config --quiet
python -m pytest tests/test_step3_docker_config.py -q
```

Observed during implementation:

- `docker compose config --quiet` exits successfully.
- `docker compose build` / `up` could not be validated because the daemon pipe
  `//./pipe/dockerDesktopLinuxEngine` was unavailable. Re-run the live build,
  healthcheck, loopback-only access, and internal-network checks once Docker
  Desktop/Engine is running.

Scope boundary: no Traefik, Kubernetes, external registry, cloud deployment, or
production secret management is implemented or implied by this sandbox.
