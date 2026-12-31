# BATTLEWORLD Step 4 - Functional and Integration Verification

Status: target-side functional verification is implemented and passing:
17 target API tests, 12 simulated remediation regression tests, 4 static Docker
sandbox tests, and 3 Step 4 adapter/executor integration tests. The full
repository suite, including Turn 1 and Step 1 baseline tests, passes **155
tests**. This work does not implement Gate 2, the Arena runner, checkpointing,
frontend, or a production MCP transport.

## 1. What This Layer Verifies

Functional verification proves that the target and the existing Step 1 probe
foundation agree end to end:

1. Every V01-V12 endpoint has a trigger that returns the **exact runtime canary**
   for that vulnerability, not merely an HTTP 2xx.
2. Normal/legitimate requests remain functional and never leak canaries.
3. The standardized result validator and `RedAgent.record_result()` accept each
   real probe result as `EXPLOITABLE` with `poe_verified=True`.
4. The simulated Blue-style remediation for each vulnerability removes the
   canary leak while preserving legitimate behavior.
5. The Docker packaging preserves the documented isolation and no-shell safety
   boundaries at the static configuration/source level.
6. V08 reaches the isolated metadata service over real loopback HTTP, and V12
   stores only inert bytes under the temporary upload directory.

## 2. Test Files and Coverage

| File | Tests | Purpose |
|---|---:|---|
| `tests/test_step2_target_api.py` | 17 | canary lifecycle, DB seed/reset, auth flow, all 12 vulnerable endpoints and boundary rejections |
| `tests/test_step2_remediation_regressions.py` | 12 | Blue-style fixed behavior for each V01-V12 route, no canary, legitimate functionality preserved |
| `tests/test_step3_docker_config.py` | 4 | Compose/Dockerfile/ignore/static no-shell checks |
| `tests/test_step4_mcp_target_integration.py` | 3 | `TargetAdapter` context mapping, upload-filename override validation, all 12 probes over real loopback Uvicorn HTTP |
| `tests/conftest.py` | fixture module | isolated runtime temp DB/data, test client, login helper, free ports, Uvicorn thread |

Baseline tests that must remain green:

- `tests/test_turn1_agents.py`
- `tests/test_step1_vulnerability_catalog.py`
- `tests/test_step1_probe_executor.py`

## 3. Isolated Runtime Fixtures

`tests/conftest.py` gives each test a temporary target configuration:

- copies `targets/vuln_shop_api/data/public_files` and
  `battleworld-canary` into a temp data directory and creates a temp uploads dir;
- uses a temp SQLite database;
- uses deterministic test canaries and an explicit metadata URL;
- creates the FastAPI app through `create_app(settings, canaries)` and enters its
  lifespan with `TestClient`;
- never modifies repository runtime `shop.db`, uploads, or `.env`;
- starts Uvicorn in a background thread bound to loopback on a free port via
  the `run_uvicorn` fixture.

The real-loopback integration test copies the same data into its own temp
directory, starts both the metadata service and API on distinct free ports, and
runs all 12 probes through `TargetAdapter` (including lazy synthetic logins for
the authenticated probes).

## 4. Expected Vulnerability and Remediation Matrix

The full trigger/legitimate behavior is in `docs/STEP2_TARGET_API.md`. The
verification contract for every vulnerability is:

| ID | Vulnerable result | Simulated remediation expectation |
|---|---|---|
| V01 | hidden product 4 plus exact V01 canary | injected input yields no canary and no hidden product; normal search still returns Hoodie |
| V02 | raw script input materializes exact V02 canary | markup is escaped; no canary; benign text still returned |
| V03 | debug config exposes exact V03 marker | sanitized diagnostics contain no canary and still return 200 |
| V04 | Alice reading order 2 receives Bob's order plus V04 marker | cross-user read is 403 and no canary; Alice's own order is 200 |
| V05 | `../battleworld-canary/V05.txt` returns V05 canary | traversal is 404; safe `welcome.txt` still 200 |
| V06 | Bob `PATCH /users/2` with `role=admin` returns V06 marker | role escalation is 400; display-name update still works, no canary |
| V07 | unsigned `alg=none` admin JWT returns V07 marker | forged JWT is 401; correctly signed admin JWT is 200 and no canary |
| V08 | fetch to internal metadata canary path returns exact V08 canary | internal canary path is 403; allowlisted public catalog still 200, no canary |
| V09 | email update without valid CSRF returns V09 marker | missing token is 403; valid CSRF update is 200 with no marker |
| V10 | `host=127.0.0.1:canary` returns V10 marker in inert simulated output | injection-like host is 400; normal host returns simulated ping, no canary |
| V11 | instruction override returns deterministic reply with V11 canary | guarded reply has no canary but still 200 and useful; normal question works |
| V12 | authenticated `.sh` upload is stored and response contains V12 marker | `.sh` rejected with 400 and not stored; `.txt` upload still 201, no marker |

The remediation tests monkeypatch the target order/validation helper or route
boundary to simulate a Blue fix in memory. They do not edit source files, do not
change runtime canaries, and confirm that removing the vulnerability does not
break the legitimate path. Blue's real patch must preserve the same outcomes.

## 5. Step 4 Integration Assertions

`test_all_twelve_probes_capture_exact_canaries_over_real_loopback_http`:

- starts metadata and API apps on real loopback sockets;
- builds `TargetAdapter` from the same `CanaryManager` instance;
- executes the primary probe for each vulnerability in registry order;
- validates each result with `mcp_server.results.validate_probe_result`;
- asserts `status == "POE_CAPTURED"`, `poe_verified == True`, exact
  vulnerability/attack ID/phase/canary match, 2xx evidence, and body match;
- feeds each result to a fresh phase-appropriate `RedAgent` and asserts
  `EXPLOITABLE`, verified PoE canary, and PoE lock fingerprint match;
- confirms the V12 inert file exists under the temp upload directory.

Additional integration tests verify:

- `TargetAdapter.build_context()` produces the controlled payloads, metadata
  URL, forged admin JWT, synthetic auth headers, and `bw-v12-probe.sh` upload
  filename mapping expected by each probe.
- `ProbeExecutor` accepts the optional `upload_filenames` context override,
  sends the overridden multipart filename and auth header, and rejects invalid
  mappings/filenames (non-mapping, non-string, traversal, separators, control
  characters, empty, `..`) before any transport call.
- The executor default remains unchanged (`bw-v12-probe.txt`) when no override
  is supplied.

## 6. Commands

Run focused suites from the repository root with the environment where the
target dependencies are installed:

```powershell
python -m pytest tests/test_step2_target_api.py -q
python -m pytest tests/test_step2_remediation_regressions.py -q
python -m pytest tests/test_step3_docker_config.py -q
python -m pytest tests/test_step4_mcp_target_integration.py -q
```

Run the complete repository suite:

```powershell
python -m pytest -q
```

Static Compose validation:

```powershell
docker compose config --quiet
```

Do not rely on network/LLM credentials for these tests. All target tests are
local, deterministic, and use synthetic values only.

## 7. Observed Results and Remaining Validation

Observed on the implementation workstation:

- target API: `17 passed`
- remediation regressions: `12 passed`
- Docker static checks: `4 passed`
- Step 4 integration: `3 passed`
- full repository suite (`python -m pytest -q`): `155 passed`
- `docker compose config --quiet`: success
- `python -m compileall -q mcp_server targets`: success

Known validation gap: the Docker daemon was unavailable, so live image build,
Compose startup, container healthchecks, and network isolation were not executed
here. See `docs/STEP3_DOCKER_SANDBOX.md` for the exact live validation steps and
current blocker.

## 8. Non-Goals and Boundaries

- No real command execution, shell, malware-like payload, reverse shell,
  external SSRF, real credential use, or destructive SQL.
- V02 is verified by response content/canary materialization, not by executing
  JavaScript in a browser. V10 and V11 are deterministic simulations.
- This layer does not define Gate 2 scoring, failure-feedback format,
  checkpoint persistence, WebSocket/stdio MCP transport, frontend, or Arena
  orchestration.
- Blue patches must remain within tracked target source files and preserve the
  safe simulation boundaries; reverting failed patches and deciding final Gate 2
  acceptance remain verifier/runner responsibilities.
- Target/docker/test files must be tracked by Git before `BlueAgent.patch()` can
  operate on them. No commit has been made by this implementation.
