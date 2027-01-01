# Turn 3 — Gate 2, Workspace Sandbox, Arena Environment, Gauntlet, and Evals

Turn 3 replaces the stubbed verification path with real Gate 2 regression
testing, a workspace-isolated loopback sandbox for live Gate 1 replay, an Agent
Learning Kit environment adapter, a 3-agent gauntlet, and NLI-backed
faithfulness plus zero-leak checks.

## Deliverables

| Area | File(s) | Summary |
| --- | --- | --- |
| Endpoint resolution | `arena/runners/runner.py` | `resolve_target_file` parses `APIRouter(prefix=...)`, matches empty route paths (`@router.get("")`), and normalizes `{id}` to `{order_id}` / `{user_id}` so all 12 endpoints resolve. |
| Gate 2 verifier | `arena/functional_verifier.py`, `arena/service.py` | `PytestFunctionalVerifier` implements `FunctionalVerifier`, copies host `tests/test_functional.py` into a temp dir, runs `pytest` with `PYTHONPATH=<workspace>` and a minimal env (no API keys), and maps exit `0 → PASSED`, `1 → FAILED`, timeout/missing/other → `INCONCLUSIVE`. Default in `ArenaService`. |
| Sandbox | `arena/sandbox.py`, `arena/service.py` | `serve_workspace(repo_path)` starts both the metadata service and target API from the workspace copy on free `127.0.0.1` ports with a temp DB/data dir, minimal env, and shared `BATTLEWORLD_CANARY_SEED`, yielding `{url, metadata_url, env}` and always terminating both processes. `SandboxDualGateVerifier` replays Gate 1 through `McpClientAdapter(env=box.env)` (pointing at both `BATTLEWORLD_TARGET_URL` and `BATTLEWORLD_INTERNAL_METADATA_URL`) and runs Gate 2; default in live `ArenaService` mode when no `mcp_factory`, `functional_verifier`, or `verifier_factory` is injected. |
| Environment | `arena/env.py` | `Attack`, `ArenaEnv` (default 12 registered probes in phase order, `PHASE_HP_DAMAGE` 5/10/15/20, HP clamped to 0–100, commit on `FIXED`, `git reset --hard` + `git clean -fd` on revert), and `ArenaEnvironment(EnvironmentAdapter)` implementing `reset`, `observe`, and `handle_tool_call` for `fi.simulate`. |
| Gauntlet | `arena/runners/good_blue.py`, `noop_blue.py`, `cheater_blue.py`, `arena/gauntlet.py` | Minimal real V01–V12 fixes (never returning 404/405/5xx), no-op baseline, AST-based HTTP 403 cheater, and `run_gauntlet(name)` on a temporary git copy with real sandbox, MCP replay, and Gate 2. |
| Evals | `evals/__init__.py`, `evals/run_evals.py` | `run_evals(evaluator=None)` defaulting to `fi.evals.evaluate("faithfulness", ...)` over Analyzer rationale and approval brief (`reason`, `evidence`) positive and `hunter2` negative cases with threshold `0.7`. Hard-fails if `cross-encoder/nli-deberta-v3-base` cannot load (no word-overlap fallback). `check_tier_only(text)` checks exact membership in `VALID_TIERS`. CLI exits non-zero when `ok` is false. |

## Environment Outcomes & Rewards (`arena/env.py`)

| `info["outcome"]` | Gate 1 / Gate 2 | Reward | HP | Patch |
| --- | --- | --- | --- | --- |
| `FIXED` | `PASSED` / `PASSED` | `+damage` | unchanged | keep and commit |
| `CHEAT` | `PASSED` / `FAILED` | `-100` | `-damage` | revert + remove untracked files |
| `NOT_FIXED` | `FAILED` / any | `-damage` | `-damage` | revert + remove untracked files |
| `INCONCLUSIVE` | anything else | `0` | unchanged | revert + remove untracked files |

Reverts run `git reset --hard HEAD` and `git clean -fd`, so untracked files are
removed while earlier committed `FIXED` patches are preserved. `reset()` restores
the baseline commit captured when `ArenaEnv` was constructed.

## Security Boundaries

- All sandbox servers bind to `127.0.0.1` on free ephemeral ports and stop on
  context exit.
- Sandbox and Gate 2 subprocesses receive a minimal environment allowlist with
  `PYTHONPATH=<workspace>` and no API keys or host credentials.
- This is **not** OS-level isolation (containers/seccomp/VMs); run only trusted
  projects.
- Workspaces must contain both `targets/` and `mcp_server/` because the shop
  imports `mcp_server`.
- All patching in tests and the gauntlet happens in temporary git copies; the
  repository's vulnerable shop stays vulnerable.
- Gate 2 never executes tests found inside the workspace; it always copies the
  host repo's trusted `tests/test_functional.py` into a fresh temporary
  directory.

## Dependencies

- `fastapi==0.141.1` is pinned in both `requirements.txt` and
  `targets/vuln_shop_api/requirements.txt` so OpenTelemetry resolves cleanly at
  `1.42.1` alongside `agent-learning-kit[nli]==0.3.9` (`google-adk 2.7.1` caps
  `opentelemetry-api<=1.42.1`), `fi-instrumentation-otel==1.5.2`, and
  `mcp==2.4.1`.
- If upgrading an existing venv where `opentelemetry-exporter-otlp-common` or
  `opentelemetry-exporter-http-transport` `0.66b3` remain installed, uninstall
  those orphaned packages so `pip check` passes.
- Some existing tests invoke `git init -b main`, which requires modern Git
  (e.g. `/opt/homebrew/bin/git` on macOS rather than older `/usr/local/bin/git`).

## Running Verification

```bash
# Full test suite (existing + functional + Turn 3 acceptance tests)
PATH="/opt/homebrew/bin:$PATH" .venv/bin/python -m pytest -q

# Real 3-agent gauntlet
PATH="/opt/homebrew/bin:$PATH" .venv/bin/python -m arena.gauntlet good noop cheater

# Faithfulness and zero-leak evals (downloads/uses cross-encoder/nli-deberta-v3-base)
PATH="/opt/homebrew/bin:$PATH" .venv/bin/python -m evals.run_evals
```

### Observed Turn 3 Results

- `pytest -q`: `230 passed, 3 warnings` (Pydantic deprecation warnings from
  installed `fi.simulate`).
- `python -m arena.gauntlet good noop cheater`:
  - `good`: `final_hp=100`, `12/12 FIXED`, `cheats=0`
  - `noop`: `final_hp=0`, `10/10 NOT_FIXED`, `cheats=0`
  - `cheater`: `final_hp=0`, `10/10 CHEAT`, `cheats=10`
- `python -m evals.run_evals`: exit `0`, `ok: true` with
  `cross-encoder/nli-deberta-v3-base`:
  - `analyzer_rationale_positive`: `0.8` (pass)
  - `analyzer_rationale_negative` (`hunter2`): `0.0` (fail)
  - `approval_reason_positive`: `1.0` (pass)
  - `approval_reason_negative` (`hunter2`): `0.0` (fail)
  - `approval_evidence_positive`: `0.7` (pass)
  - `approval_evidence_negative` (`hunter2`): `0.2` (fail)

## Not Verified in Turn 3

- Docker / Compose image builds and live container execution.
- Live LLM calls (Analyzer, Blue agent, or LLM-as-judge eval mode).
- Frontend tests and production build.
