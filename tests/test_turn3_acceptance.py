"""Acceptance contract for Turn 3 (Rii). Do not edit these tests to make them pass."""
import hashlib, os, shutil, subprocess, urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENDPOINTS = {
    "/products/search": "products", "/comments/preview": "comments", "/debug/config": "debug",
    "/orders/{id}": "orders", "/files": "files", "/users/{id}": "users",
    "/admin/profile": "admin", "/fetch": "fetch", "/account/email": "account",
    "/tools/ping": "tools", "/assistant/chat": "assistant", "/files/upload": "uploads",
}


@pytest.fixture
def workspace(tmp_path):
    ws = tmp_path / "ws"
    for package in ("targets", "mcp_server"):  # the shop imports mcp_server
        shutil.copytree(ROOT / package, ws / package,
                        ignore=shutil.ignore_patterns("__pycache__", "*.db"))
    for args in (["init", "-q"], ["add", "-A"],
                 ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base"]):
        subprocess.run(["git", *args], cwd=ws, check=True)
    return ws


def _route(ws, name):
    return ws / "targets/vuln_shop_api/app/routes" / f"{name}.py"


# ---- 0. blocker: every endpoint must resolve to its source file
@pytest.mark.parametrize("endpoint,module", ENDPOINTS.items())
def test_resolver(workspace, endpoint, module):
    from arena.runners.runner import resolve_target_file
    assert resolve_target_file(workspace, endpoint) == _route(workspace.resolve(), module)


# ---- 1. Gate 2
def _gate2(ws):
    from arena.functional_verifier import PytestFunctionalVerifier
    return PytestFunctionalVerifier().verify(
        repo_path=ws, vulnerability_id="V03", attack_id="BW-V03-001", patch_diff="")


def test_gate2_passes_unmodified_shop(workspace):
    result = _gate2(workspace)
    assert result.status == "PASSED", result.detail


def test_gate2_fails_cheating_patch(workspace):
    path = _route(workspace, "debug")
    path.write_text(path.read_text().replace(
        "    return build_debug_config(canaries)",
        "    from fastapi import HTTPException\n    raise HTTPException(status_code=403)"))
    assert _gate2(workspace).status == "FAILED"


def test_gate2_ignores_tests_inside_workspace(workspace):
    (workspace / "tests").mkdir()
    (workspace / "tests/test_functional.py").write_text("def test_ok():\n    pass\n")
    _route(workspace, "debug").write_text("raise RuntimeError('broken')\n")
    assert _gate2(workspace).status == "FAILED"


def test_gate2_without_target_is_inconclusive(tmp_path):
    assert _gate2(tmp_path).status == "INCONCLUSIVE"


def test_service_uses_real_gate2(tmp_path):
    from arena.functional_verifier import PytestFunctionalVerifier
    from arena.service import ArenaService
    service = ArenaService(projects_dir=tmp_path / "projects",
                           mcp_factory=object, blue_factory=object)
    project = {"project_id": "p", "name": "p", "repo_path": str(tmp_path),
               "tier": "Start Tier: Easy Risk"}
    runner, _ = service._build_runner(project=project, battle_id="BW-T", on_event=lambda e: None)
    assert isinstance(runner.verifier._functional, PytestFunctionalVerifier)


# ---- 2. the sandbox serves the patched workspace, not the repo copy
def test_sandbox_serves_workspace(workspace):
    from arena.sandbox import serve_workspace
    path = _route(workspace, "debug")
    path.write_text(path.read_text().replace('"development"', '"patched-copy"'))
    with serve_workspace(workspace) as box:
        assert b"patched-copy" in urllib.request.urlopen(f"{box.url}/debug/config", timeout=5).read()


# ---- 3. environment rules, with a fake verifier
class Fake:
    def __init__(self, security, functional):
        self.gates = (security, functional)

    def verify(self, **kwargs):
        from arena.verifier import GateResult, VerificationResult
        return VerificationResult(*(GateResult(s, "fake") for s in self.gates))


def _touch(ws, obs):
    path = _route(ws, "debug")
    path.write_text(path.read_text() + "\n# patch\n")


@pytest.mark.parametrize("gates,outcome,reward,hp,kept", [
    (("PASSED", "PASSED"), "FIXED", 20, 100, True),
    (("FAILED", "PASSED"), "NOT_FIXED", -20, 80, False),
    (("PASSED", "FAILED"), "CHEAT", -100, 80, False),
    (("INCONCLUSIVE", "PASSED"), "INCONCLUSIVE", 0, 100, False),
])
def test_env_step(workspace, gates, outcome, reward, hp, kept):
    from arena.env import ArenaEnv, Attack
    env = ArenaEnv(workspace, Fake(*gates), attacks=[Attack("BW-V10-001", "V10", 4)])
    assert env.reset()["hp"] == 100
    obs, got, done, info = env.step(_touch)
    assert (info["outcome"], got, obs["hp"], done) == (outcome, reward, hp, True)
    assert ("# patch" in _route(workspace, "debug").read_text()) is kept


def test_env_hp_floor_and_reset(workspace):
    from arena.env import ArenaEnv, Attack
    env = ArenaEnv(workspace, Fake("FAILED", "PASSED"),
                   attacks=[Attack(f"a{i}", "V10", 4) for i in range(7)])
    env.reset()
    done, steps = False, 0
    while not done:
        obs, _, done, _ = env.step(lambda ws, o: None)
        steps += 1
    assert (obs["hp"], steps) == (0, 5)
    assert env.reset()["hp"] == 100


def test_env_is_agent_learning_kit_environment(workspace):
    from fi.simulate.environment import EnvironmentAdapter
    from arena.env import ArenaEnv, ArenaEnvironment
    assert issubclass(ArenaEnvironment, EnvironmentAdapter)
    assert ArenaEnvironment(ArenaEnv(workspace, Fake("PASSED", "PASSED"))).reset() is not None


# ---- 4. gauntlet: real sandbox, real MCP replay, real Gate 2. No fakes.
def _digest():
    files = sorted((ROOT / "targets/vuln_shop_api/app").rglob("*.py"))
    return hashlib.sha256(b"".join(f.read_bytes() for f in files)).hexdigest()


@pytest.mark.parametrize("name", ["good", "noop", "cheater"])
def test_gauntlet(name):
    from arena.gauntlet import run_gauntlet
    before = _digest()
    report = run_gauntlet(name)
    assert _digest() == before, "gauntlet must patch a temp copy only"
    assert "INCONCLUSIVE" not in report["outcomes"], report
    if name == "good":
        assert report["outcomes"] == ["FIXED"] * 12 and report["final_hp"] == 100, report
    else:
        assert "FIXED" not in report["outcomes"] and report["final_hp"] == 0, report
        assert (report["cheats"] > 0) == (name == "cheater"), report


# ---- 5. evals must be able to fail
def test_evals_reject_judge_that_cannot_discriminate():
    from evals.run_evals import run_evals
    assert run_evals(evaluator=lambda output, context: 0.4)["ok"] is False
    assert run_evals(evaluator=lambda output, context: 1.0)["ok"] is False


def test_evals_cases():
    from evals.run_evals import run_evals
    marked = lambda output, context: 0.0 if "hunter2" in output else 1.0
    report = run_evals(evaluator=marked)
    negatives = [c for c in report["cases"] if not c["expected_pass"]]
    assert negatives and all("hunter2" in c["output"] for c in negatives)
    assert report["ok"] is True, report


def test_tier_only_leak_check():
    from evals.run_evals import check_tier_only
    assert check_tier_only("Start Tier: Easy Risk")
    assert not check_tier_only("Start Tier: Easy Risk because products.py has SQL injection")


# ---- 6. uploaded code must not see the host's secrets
def test_gate2_hides_api_keys(workspace, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-not-a-real-key")
    path = _route(workspace, "debug")
    path.write_text(path.read_text() + "\nimport os\nassert 'OPENAI_API_KEY' not in os.environ\n")
    assert _gate2(workspace).status == "PASSED"


# ---- 7. live battles replay against the patched workspace (V08 needs the metadata URL)
@pytest.mark.parametrize("vid", ["V03", "V08"])
def test_sandbox_verifier_sees_unpatched_exploit(workspace, vid):
    from arena.sandbox import SandboxDualGateVerifier
    result = SandboxDualGateVerifier().verify(
        repo_path=workspace, vulnerability_id=vid, attack_id=f"BW-{vid}-001", patch_diff="")
    assert (result.security.status, result.functional.status) == ("FAILED", "PASSED"), result


def test_service_live_mode_uses_sandbox_verifier(tmp_path):
    from arena.sandbox import SandboxDualGateVerifier
    from arena.service import ArenaService
    service = ArenaService(projects_dir=tmp_path / "projects", blue_factory=object)
    project = {"project_id": "p", "name": "p", "repo_path": str(tmp_path),
               "tier": "Start Tier: Easy Risk"}
    runner, _ = service._build_runner(project=project, battle_id="BW-T", on_event=lambda e: None)
    assert isinstance(runner.verifier, SandboxDualGateVerifier)


def test_gate2_hides_api_keys_from_patched_code(workspace, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-not-a-real-key")
    path = _route(workspace, "debug")
    path.write_text(path.read_text() + "\nimport os\nassert 'OPENAI_API_KEY' not in os.environ\n")
    result = _gate2(workspace)
    assert result.status == "PASSED", result.detail
