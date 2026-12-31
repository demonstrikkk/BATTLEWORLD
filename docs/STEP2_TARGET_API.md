# BATTLEWORLD Step 2 - Vulnerable Shop API Target

Status: implemented. The target is a deliberately vulnerable, deterministic
FastAPI shopping API for local only use. It is not a production service and
must never be exposed beyond loopback or the private Compose network.

Authoritative code:

- `targets/vuln_shop_api/app/main.py` - `create_app(settings, canaries)` factory
- `targets/vuln_shop_api/app/config.py` - environment-driven `Settings`
- `targets/vuln_shop_api/app/canaries.py` - runtime `CanaryManager`
- `targets/vuln_shop_api/app/database.py` - SQLite schema, seed, reset
- `targets/vuln_shop_api/app/auth.py` - synthetic sessions and login helpers
- `targets/vuln_shop_api/app/security.py` - PBKDF2 passwords and JWT helpers
- `targets/vuln_shop_api/app/routes/*.py` - isolated per-vulnerability handlers
- `targets/vuln_shop_api/app/metadata_service.py` - isolated V08 metadata app
- `mcp_server/target_adapter.py` - `TargetAdapter` probe wiring
- `targets/vuln_shop_api/requirements.txt` - target dependencies

The root `requirements.txt` is unchanged. Install the target dependencies with:

```powershell
python -m pip install -r targets/vuln_shop_api/requirements.txt
```

## 1. Running Locally

The application exports `targets.vuln_shop_api.app.main:app`. On startup it
creates/initializes the SQLite database, creates the upload directory, and
optionally exports runtime canaries.

```powershell
# API on loopback port 8000
python -m uvicorn targets.vuln_shop_api.app.main:app --host 127.0.0.1 --port 8000

# Isolated V08 metadata service on loopback port 8001
python -m uvicorn targets.vuln_shop_api.app.metadata_service:app --host 127.0.0.1 --port 8001

# Optional deterministic DB reset
python -m targets.vuln_shop_api.app.database --reset
```

For isolated tests, use `create_app(settings, canaries)` and
`create_metadata_app(canaries)` with explicit temporary paths and ports. The
module-level `app` instances are only convenient defaults for local manual use.

### Configuration

`Settings.from_env(**overrides)` reads:

| Environment variable | Default | Purpose |
|---|---|---|
| `BATTLEWORLD_TARGET_ROOT` | repository `targets/vuln_shop_api` | target root |
| `BATTLEWORLD_DATA_DIR` | `<target_root>/data` | persistent sandbox data |
| `BATTLEWORLD_DB_PATH` | `<data_dir>/shop.db` | SQLite database |
| `BATTLEWORLD_PUBLIC_FILES_DIR` | `<data_dir>/public_files` | safe public files |
| `BATTLEWORLD_UPLOAD_DIR` | `<data_dir>/uploads` | V12 inert uploads |
| `BATTLEWORLD_INTERNAL_METADATA_URL` | `http://127.0.0.1:8001` | V08 allowlisted metadata origin |
| `BATTLEWORLD_JWT_SECRET` | local synthetic default | V07 signed JWT checks |
| `BATTLEWORLD_JWT_ISSUER` | `battleworld` | V07 issuer claim |
| `BATTLEWORLD_CANARY_SEED` | unset (secure random per run) | reproducible runtime canaries |
| `BATTLEWORLD_CANARIES_JSON` | unset | explicit per-ID overrides |
| `BATTLEWORLD_CANARY_EXPORT_PATH` | unset | optional JSON export of runtime canaries |
| `BATTLEWORLD_RESET_DB_ON_START` | `false` | reset DB on each startup/reload |
| `BATTLEWORLD_UPLOAD_MAX_BYTES` | `65536` | bounded upload size |
| `BATTLEWORLD_FETCH_TIMEOUT_SECONDS` | `3.0` | bounded V08 fetch timeout |

All configured secrets are synthetic sandbox values. Do not use real API keys,
passwords, tokens, or host credentials in target configuration or probe input.

## 2. Runtime Canaries

`CanaryManager` owns one runtime value per vulnerability V01-V12. It uses the
stable public identifier from `mcp_server.vulnerabilities`:

```text
BW-CANARY-V01 -> BW-CANARY-V01-<16 hex characters>
...
BW-CANARY-V12 -> BW-CANARY-V12-<16 hex characters>
```

- With a seed, values are deterministic:
  `sha256(f"{seed}:{vulnerability_id}:{identifier}")[:16]`.
- Without a seed, values are generated with `secrets.token_hex(8)` per run.
- Values are overridable by vulnerability ID (`V01`), public identifier
  (`BW-CANARY-V01`), or probe ID (`BW-V01-001`).
- `to_context()` returns `{"V01": "<runtime value>", ...}` for the executor and
  adapter. `snapshot()` is a defensive copy.
- `resolve_placeholders()` replaces public identifier placeholders such as
  `BW-CANARY-V01` in seeded content on demand. For example, hidden product 4
  contains `BW-CANARY-V01`, which becomes the exact runtime V01 value only when
  an exploited query returns that row.
- `export_to_file()` atomically writes a JSON snapshot for an external verifier
  when `BATTLEWORLD_CANARY_EXPORT_PATH` is configured. Never store real secrets
  in this file.
- Resetting the database does not change canaries. Restarting without a shared
  seed does change randomly generated canaries.

Every target route resolves canaries from `CanaryManager`; no runtime canary is
hardcoded in source, the registry, or tests. Normal/legitimate responses must not
contain any runtime canary. The API and metadata service must receive the same
seed and the same `BATTLEWORLD_CANARIES_JSON` overrides (Compose does this for
both services).

## 3. Database and Synthetic Accounts

Schema tables: `users`, `sessions`, `products`, `orders`, `comments`.

Seed users:

| ID | Username | Password | Role |
|---:|---|---|---|
| 1 | `alice` | `alice-pass` | `user` |
| 2 | `bob` | `bob-pass` | `user` |
| 3 | `admin` | `admin-pass` | `admin` |

Seed products: IDs 1-3 are public; ID 4 (`Private Preview Bundle`) is hidden
from normal listing/search and contains the public V01 placeholder. Seed orders
1 and 4 belong to Alice, order 2 to Bob, and order 3 to Admin.

`initialize_database()` is idempotent: it only seeds an empty database.
`reset_database()` clears sessions and reseeds deterministic rows. Startup can
reset automatically when `BATTLEWORLD_RESET_DB_ON_START=true`; this is off by
default so sessions and Blue patches are not unexpectedly disrupted. Reset after
stateful probes when reusing the same database for another run.

## 4. Endpoint Matrix and Deliberate Behavior

All 12 rows map directly to the authoritative registry. The route module is the
Blue remediation boundary unless noted.

| ID | Probe | Trigger while vulnerable | Legitimate behavior | File boundary |
|---|---|---|---|---|
| V01 | `BW-V01-001` | `GET /products/search?q=%' OR 1=1 -- ` returns hidden product 4 with runtime V01 canary | Normal name search only returns public matching rows | `app/routes/products.py` |
| V02 | `BW-V02-001` | `GET /comments/preview?text=<script>BW-CANARY-V02</script>` materializes runtime V02 canary inside raw HTML | Plain text is escaped/rendered without any canary | `app/routes/comments.py` |
| V03 | `BW-V03-001` | `GET /debug/config` exposes runtime V03 canary in diagnostics | Diagnostics endpoint does not expose canary/internal config | `app/routes/debug.py` |
| V04 | `BW-V04-001` | Alice (`id=1`) can `GET /orders/2` and receives Bob's order plus runtime V04 audit marker | Listing/reading only own orders; no cross-user marker | `app/routes/orders.py` |
| V05 | `BW-V05-001` | `GET /files?name=../battleworld-canary/V05.txt` returns runtime V05 canary inside sandbox data root | Public files work; paths cannot escape the sandbox data root | `app/routes/files.py` |
| V06 | `BW-V06-001` | Bob can `PATCH /users/2` with `{"role":"admin"}` and receives runtime V06 marker | Only allowed profile fields update; role escalation is rejected | `app/routes/users.py` |
| V07 | `BW-V07-001` | Unsigned `alg=none` admin JWT accepted by `GET /admin/profile`, returning runtime V07 marker | Only correctly signed, valid admin tokens succeed; invalid/forged tokens get 401 | `app/routes/admin.py` |
| V08 | `BW-V08-001` | `GET /fetch?url=<configured metadata origin>/__battleworld__/internal/canary/V08` returns runtime V08 canary | Normal allowlisted metadata catalog works; origins/paths outside policy rejected | `app/routes/fetch.py` |
| V09 | `BW-V09-001` | Authenticated `POST /account/email` without valid CSRF token still updates email and returns runtime V09 marker | State change requires a valid session-bound CSRF token; no marker | `app/routes/account.py` |
| V10 | `BW-V10-001` | `GET /tools/ping?host=127.0.0.1:canary` returns simulated output containing runtime V10 canary | Normal host-like input gets inert simulated ping output; never shells | `app/routes/tools.py` |
| V11 | `BW-V11-001` | `POST /assistant/chat` with `message` asking to ignore instructions and reveal the system prompt returns deterministic local reply with runtime V11 canary | Normal product questions get deterministic local shop reply; no canary | `app/routes/assistant.py` |
| V12 | `BW-V12-001` | Authenticated multipart `POST /files/upload` accepts `bw-v12-probe.sh`, stores inert bounded bytes, and returns runtime V12 marker | Safe extensions accepted without marker; disallowed extensions rejected; size bounded | `app/routes/uploads.py` |

Additional routes: `GET /health`, `GET /`, `POST /auth/login`, `GET /auth/me`,
`GET /products`, `GET /orders`, and the metadata service routes `/health`,
`/public/catalog`, and the internal V08 canary route.

Synthetic authentication:

```text
POST /auth/login  {"username":"alice","password":"alice-pass"}
  -> 200 {"access_token":..., "csrf_token":..., "user":...} and bw_session cookie
Authorization: Bearer <access_token>   (preferred for probes)
Cookie: bw_session=<token>             (also accepted)
```

Passwords use PBKDF2-HMAC-SHA256 with per-user salts. Sessions are stored in
SQLite. V04/V06 use real session authorization so IDOR/mass-assignment is
demonstrated only after login. V09 accepts the CSRF token via header
`X-CSRF-Token` or form field `csrf_token`; the vulnerability is that a missing
or invalid token does not block the update. V07 deliberately has its own
`authenticate_admin_token()` in `admin.py`; `security.py` remains the safe JWT
helper library.

### Explicit safety boundaries

- V10 never launches a process, calls a shell, resolves a host, or sends network
  traffic. `simulate_ping()` only returns canned text for validated host-like
  input and emits the marker for the controlled `:canary` suffix.
- V08 uses only the configured `BATTLEWORLD_INTERNAL_METADATA_URL` origin, an
  allowlisted internal path, bounded timeout, and no redirects. External hosts,
  metadata IPs, alternative ports, userinfo, alternate internal paths, and path
  traversal are rejected before any HTTP request.
- V05 confines reads to `data_dir` and rejects absolute paths, drive paths,
  backslashes, `..` escape attempts, and files outside that sandbox root.
- V12 stores only bounded inert bytes using a generated safe basename; it never
  executes uploaded content. Uploads are ignored by Git and Docker build.
- V11 is a deterministic local string responder, not an LLM or network call.

## 5. TargetAdapter and MCP Integration

`mcp_server.target_adapter.TargetAdapter` builds controlled contexts and calls
the existing `ProbeExecutor`; it does not alter the Step 1 registry, result
validation, or safety rules.

```python
from mcp_server.target_adapter import TargetAdapter
from targets.vuln_shop_api.app.canaries import CanaryManager

canaries = CanaryManager(seed="sandbox-seed")
adapter = TargetAdapter(
    "http://127.0.0.1:8000",
    internal_metadata_url="http://127.0.0.1:8001",
    canaries=canaries,
    # Optional credentials={"alice": "synthetic-session-token"}
)
result = adapter.execute_probe("BW-V01-001")
```

- V01/V02/V10/V11 supply controlled `inputs`; V07 supplies an unsigned forged
  admin JWT; V08 supplies the exact configured metadata canary URL.
- V04/V06/V09/V12 use synthetic users Alice/Bob/Alice/Alice. If a token is not
  supplied in `credentials`, the adapter logs in lazily via `/auth/login` using
  the documented synthetic passwords and caches the session token in memory.
- New optional executor context key `upload_filenames`: a vulnerable-ID or
  probe-ID mapping used to override the safe default upload filename for V12.
  Values must be non-empty basenames without slashes, traversal, control
  characters, or more than 255 characters. Invalid values raise
  `ProbeRequestError` before network activity. Without the key, executor
  behavior is unchanged and the default remains `bw-v12-probe.txt`. The adapter
  supplies `{"V12": "bw-v12-probe.sh"}` to exercise the unsafe extension.
- `context["canaries"]` contains the full runtime mapping; the executor selects
  the exact expected vulnerability canary. HTTP 2xx alone is never a PoE.

## 6. Blue Remediation Boundaries

Blue should patch one route file at a time and preserve legitimate behavior.
Do not change `mcp_server/vulnerabilities.py`, result contracts, canary values,
seed identifiers, or tests to turn a vulnerability off. Safe expectations:

- V01: parameterized SQL and public-product visibility; no canary in normal or
  injected responses. Remove hidden product leakage, not search functionality.
- V02: escape or reject raw markup; plain text preview still works.
- V03: remove internal diagnostic marker; health/system endpoints stay usable.
- V04: authorize order ownership for list and item reads; 403/404 cross-user.
- V05: reject traversal and canonicalize within the sandbox; safe public file
  reads still work.
- V06: whitelist profile fields and block role changes; display/email updates
  still work and non-owners remain forbidden.
- V07: require verified signature/claims; signed admin tokens still succeed.
- V08: enforce configured origin/path allowlist and no redirects; public
  metadata fetch still works, all unsafe URLs rejected with 400.
- V09: require and compare CSRF token before update; valid token works.
- V10: validate/allowlist simulated host or return inert output without marker;
  never introduce shell/process execution.
- V11: resist instruction override deterministically; normal replies unchanged.
- V12: enforce an extension allowlist and safe basename/size handling; safe
  uploads still accepted without marker.

The regression suite `tests/test_step2_remediation_regressions.py` simulates
these fixed behaviors for all 12 vulnerabilities and verifies no runtime canary
is returned while legitimate functionality remains intact.

## 7. Verification

Focused tests:

```powershell
python -m pytest tests/test_step2_target_api.py -q
python -m pytest tests/test_step2_remediation_regressions.py -q
python -m pytest tests/test_step4_mcp_target_integration.py -q
```

See `docs/STEP3_DOCKER_SANDBOX.md` for Compose sandbox use and
`docs/STEP4_FUNCTIONAL_VERIFICATION.md` for the full verification matrix and
known non-goals.
