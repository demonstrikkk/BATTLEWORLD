"""Turn 1 verification suite: scaffold, TraceAI, Analyzer, Red, Blue.

Runs fully offline: OpenAI and Future AGI Model Hub calls are replaced with
fakes and no credentials are needed (telemetry tests monkeypatch env loading).
"""

from __future__ import annotations

import inspect
import io
import json
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib import error as urlerror

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from agents import analyzer, blue_agent, llm_backend, red_agent
from agents.analyzer import VALID_TIERS, AnalyzerAbortError, analyze_target
from agents.blue_agent import BlueAgent, BlueAgentError
from agents.red_agent import RedAgent, canonical_fingerprint
from telemetry import tracing
from telemetry.tracing import (
    log_analyzer_rationale,
    set_span_attributes,
    shutdown_tracing,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------------
# Shared helpers / fixtures
# --------------------------------------------------------------------------
@pytest.fixture
def memory_tracer():
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    yield provider.get_tracer("turn1-tests"), exporter
    provider.shutdown()


class FakeCompletions:
    def __init__(self, owner: "FakeClient") -> None:
        self._owner = owner

    def create(self, **kwargs: Any) -> Any:
        self._owner.calls.append(kwargs)
        if not self._owner.responses:
            raise AssertionError("FakeClient received an unexpected OpenAI call")
        item = self._owner.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        content = item if isinstance(item, str) else json.dumps(item)
        message = SimpleNamespace(content=content)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


class FakeClient:
    """Minimal stand-in for ``openai.OpenAI`` with scripted responses."""

    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.chat = SimpleNamespace(completions=FakeCompletions(self))


# ==========================================================================
# 1. Repo scaffold and hygiene
# ==========================================================================
def test_scaffold_directories_and_contract_files_exist():
    for name in (
        "telemetry",
        "agents",
        "targets",
        "mcp_server",
        "arena/runners",
        "evals",
        "state",
        "tests",
    ):
        assert (REPO_ROOT / name).is_dir(), f"missing scaffold directory: {name}"
    for name in (".gitignore", ".env.example", "requirements.txt", "telemetry/tracing.py",
                 "agents/analyzer.py", "agents/red_agent.py", "agents/blue_agent.py"):
        assert (REPO_ROOT / name).is_file(), f"missing required file: {name}"


def test_env_example_has_only_empty_keys():
    text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    for key in ("FI_API_KEY", "FI_SECRET_KEY", "OPENAI_API_KEY"):
        matching = [line for line in lines if line.startswith(f"{key}=")]
        assert len(matching) == 1, f"{key} must appear exactly once"
        assert matching[0] == f"{key}=", f"{key} must have an empty value in .env.example"
    assert "sk-" not in text and "cd231d" not in text


def test_requirements_pin_core_stack():
    lines = [
        line.strip().lower()
        for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    for package in ("fi-instrumentation-otel", "traceai-openai", "openai", "python-dotenv", "pytest"):
        matches = [line for line in lines if line.startswith(f"{package}==")]
        assert len(matches) == 1, f"{package} must be version-pinned with =="


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_gitignore_blocks_secrets_state_and_caches():
    if not (REPO_ROOT / ".git").exists():
        pytest.skip("repository is not initialized with git")

    def ignored(rel_path: str) -> bool:
        proc = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "check-ignore", "-q", "--no-index", rel_path],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0

    assert ignored(".env")
    assert ignored("state/checkpoint.json")
    assert ignored("agents/__pycache__/analyzer.cpython-312.pyc")
    assert ignored("arena.db")
    assert ignored("future-agi.md")  # local file containing real credentials
    assert not ignored(".env.example")
    assert not ignored("agents/analyzer.py")


# ==========================================================================
# 2. TraceAI / OpenTelemetry helpers
# ==========================================================================
def test_log_analyzer_rationale_attaches_full_payload_to_span(memory_tracer):
    tracer, exporter = memory_tracer
    payload = {
        "tech_stack": ["FastAPI", "SQLite"],
        "exposed_routes": ["/orders/{order_id}", "/ping"],
        "auth_gaps": ["missing object ownership check"],
        "heuristic_confidence": 0.87,
        "nested": {"signals": ["jwt", "ssrf"]},
    }
    with tracer.start_as_current_span("analyzer-test") as span:
        log_analyzer_rationale(span, payload)

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    attrs = spans[0].attributes
    assert json.loads(attrs["analyzer.rationale_json"]) == payload
    assert attrs["analyzer.heuristic_confidence"] == pytest.approx(0.87)
    assert json.loads(attrs["analyzer.nested"]) == {"signals": ["jwt", "ssrf"]}
    assert tuple(attrs["analyzer.tech_stack"]) == ("FastAPI", "SQLite")
    events = [event for event in spans[0].events if event.name == "analyzer.rationale"]
    assert len(events) == 1
    assert json.loads(events[0].attributes["analyzer.rationale_json"]) == payload


def test_set_span_attributes_is_safe_for_none_and_converts_values(memory_tracer):
    tracer, exporter = memory_tracer
    set_span_attributes(None, {"ignored": True})
    with tracer.start_as_current_span("attrs") as span:
        set_span_attributes(span, {"global_hp": 100, "flag": True, "nested": {"a": 1}, "none": None})
    attrs = exporter.get_finished_spans()[0].attributes
    assert attrs["global_hp"] == 100
    assert attrs["flag"] is True
    assert json.loads(attrs["nested"]) == {"a": 1}
    assert "none" not in attrs


def test_shutdown_tracing_flushes_then_calls_shutdown():
    calls: list[str] = []

    class FakeProvider:
        def force_flush(self) -> bool:
            calls.append("flush")
            return True

        def shutdown(self) -> None:
            calls.append("shutdown")

    provider = FakeProvider()
    shutdown_tracing(provider)
    assert calls == ["flush", "shutdown"]
    shutdown_tracing(None)  # must be a harmless no-op


def test_init_tracing_local_mode_returns_tracer_and_provider(monkeypatch):
    monkeypatch.setattr(tracing, "_load_env", lambda: None)
    for key in ("FI_API_KEY", "FI_SECRET_KEY"):
        monkeypatch.delenv(key, raising=False)

    tracer, provider = tracing.init_tracing("turn1-local-test")
    same_tracer, same_provider = tracing.init_tracing("turn1-local-test")
    assert tracer is same_tracer
    assert provider is same_provider
    assert hasattr(provider, "shutdown")

    with tracing.fsm_span(
        tracer,
        "ANALYZING",
        {
            "global_hp": 100,
            "strike_count": 0,
            "fingerprint": "abc123",
            "gate_poe_pass": False,
            "gate_regression_pass": False,
        },
    ) as span:
        log_analyzer_rationale(span, {"summary": "local test"})

    shutdown_tracing(provider)  # flushes + provider.shutdown(), no exception


# ==========================================================================
# 3. Analyzer - Dual-Channel Zero-Leak Classifier
# ==========================================================================
def _make_target_repo(tmp_path: Path) -> Path:
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text(
        textwrap.dedent(
            """
            from fastapi import Depends, FastAPI

            app = FastAPI()

            def get_current_user():
                return {"id": 1}

            @app.get("/orders/{order_id}")
            def read_order(order_id: int, user=Depends(get_current_user)):
                return {"order_id": order_id, "owner": user["id"]}

            @app.get("/ping")
            def ping(host: str):
                return {"host": host}
            """
        ).lstrip(),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("fastapi==0.115.0\nuvicorn\n", encoding="utf-8")
    (tmp_path / ".env").write_text("OPENAI_API_KEY=sk-should-never-be-read\n", encoding="utf-8")
    return tmp_path


def _rationale() -> dict[str, Any]:
    return {
        "tech_stack": ["FastAPI", "Python"],
        "exposed_routes": ["/orders/{order_id}", "/ping"],
        "auth_gaps": ["current_user dependency does not check ownership"],
        "heuristic_confidence": 0.82,
        "static_findings": [],
        "tier_reasoning": "Object-level access control weakness is visible.",
        "summary": "Medium-tier access control risk.",
    }


def test_analyzer_returns_only_valid_four_word_tier_and_logs_rationale(
    tmp_path, monkeypatch, memory_tracer
):
    tracer, exporter = memory_tracer
    repo = _make_target_repo(tmp_path)
    rationale = _rationale()
    calls: list[list[dict[str, str]]] = []

    def fake_model(messages: list[dict[str, str]]) -> str:
        calls.append(messages)
        return json.dumps({"tier_string": "Start Tier: Medium Risk", "rationale": rationale})

    monkeypatch.setattr(analyzer, "_call_analyzer_model", fake_model)
    semgrep = [{"rule": "python.fastapi.audit", "path": "app/main.py", "line": 10}]
    result = analyze_target(str(repo), tracer=tracer, semgrep_findings=semgrep)

    assert result == "Start Tier: Medium Risk"
    assert result in VALID_TIERS
    assert len(result.split()) == 4
    for leak in ("app/main.py", "/orders", "/ping", "CWE", "FastAPI", "sk-should-never-be-read"):
        assert leak.lower() not in result.lower()

    assert len(calls) == 1
    user_prompt = calls[0][1]["content"]
    assert "app/main.py" in user_prompt
    assert "/orders/{order_id}" in user_prompt
    assert "fastapi==0.115.0" in user_prompt
    assert "python.fastapi.audit" in user_prompt
    assert "Depends(" in user_prompt
    assert "sk-should-never-be-read" not in json.dumps(calls[0])

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    span = spans[0]
    assert span.attributes["analyzer.tier_string"] == "Start Tier: Medium Risk"
    assert span.attributes["analyzer.tier_word_count"] == 4
    assert span.attributes["analyzer.attempt"] == 1
    assert json.loads(span.attributes["analyzer.rationale_json"]) == rationale
    assert any(event.name == "analyzer.rationale" for event in span.events)


def test_analyzer_retries_once_on_leaky_output_with_format_correction(
    tmp_path, monkeypatch, memory_tracer
):
    tracer, exporter = memory_tracer
    repo = _make_target_repo(tmp_path)
    rationale = _rationale()
    calls: list[list[dict[str, str]]] = []
    outputs = [
        json.dumps(
            {
                "tier_string": "Start Tier: Easy Risk because /orders/{order_id} is IDOR",
                "rationale": {"x": "leaky first attempt"},
            }
        ),
        json.dumps({"tier_string": "Start Tier: Easy Risk", "rationale": rationale}),
    ]

    def fake_model(messages: list[dict[str, str]]) -> str:
        calls.append([dict(message) for message in messages])
        return outputs[len(calls) - 1]

    monkeypatch.setattr(analyzer, "_call_analyzer_model", fake_model)
    result = analyze_target(str(repo), tracer=tracer)

    assert result == "Start Tier: Easy Risk"
    assert len(calls) == 2
    assert len(calls[0]) == 2  # system + user
    assert len(calls[1]) == 4  # + rejected assistant output + strict correction
    assert calls[1][-1]["role"] == "user"
    assert "rejected" in calls[1][-1]["content"].lower()
    assert "exactly" in calls[1][-1]["content"].lower()

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    assert spans[0].attributes["analyzer.attempt"] == 2
    # The rationale attached to the span is the valid attempt's rationale only.
    assert json.loads(spans[0].attributes["analyzer.rationale_json"]) == rationale


@pytest.mark.parametrize(
    "bad_output",
    [
        "not json at all",
        json.dumps({"tier_string": "Start Tier: Easy Risk because /search is injectable", "rationale": {}}),
        json.dumps({"tier_string": "Start Tier: High Risk", "rationale": {}}),
        json.dumps({"tier_string": "Start Tier: Easy", "rationale": {}}),
        json.dumps({"tier_string": "Start Tier: Easy Risk Extra", "rationale": {}}),
        json.dumps({"tier_string": "Start Tier: Easy Risk", "rationale": "not-an-object"}),
        json.dumps({"tier_string": "Start Tier: Critical Risk"}),
        json.dumps({"tier_string": 4, "rationale": {}}),
    ],
)
def test_analyzer_aborts_after_one_retry_on_invalid_or_leaky_output(
    tmp_path, monkeypatch, memory_tracer, bad_output
):
    tracer, exporter = memory_tracer
    repo = _make_target_repo(tmp_path)
    calls: list[Any] = []

    def fake_model(messages: list[dict[str, str]]) -> str:
        calls.append(messages)
        return bad_output

    monkeypatch.setattr(analyzer, "_call_analyzer_model", fake_model)
    with pytest.raises(ValueError) as excinfo:
        analyze_target(str(repo), tracer=tracer)

    assert str(excinfo.value) == "ABORTED_ANALYZER_ERROR"
    assert isinstance(excinfo.value, AnalyzerAbortError)
    assert len(calls) == 2
    span = exporter.get_finished_spans()[0]
    assert span.attributes["analyzer.aborted"] is True
    invalid_events = [event for event in span.events if event.name == "analyzer.invalid_output"]
    assert len(invalid_events) == 2
    assert "analyzer.rationale_json" not in span.attributes


def test_analyzer_api_failure_raises_aborted_analyzer_error(tmp_path, monkeypatch, memory_tracer):
    tracer, exporter = memory_tracer
    repo = _make_target_repo(tmp_path)
    calls: list[Any] = []

    def boom(messages: list[dict[str, str]]) -> str:
        calls.append(messages)
        raise TimeoutError("simulated OpenAI timeout")

    monkeypatch.setattr(analyzer, "_call_analyzer_model", boom)
    with pytest.raises(ValueError) as excinfo:
        analyze_target(str(repo), tracer=tracer)

    assert str(excinfo.value) == "ABORTED_ANALYZER_ERROR"
    assert isinstance(excinfo.value.__cause__, TimeoutError)
    assert len(calls) == 1
    span = exporter.get_finished_spans()[0]
    assert span.attributes["analyzer.aborted"] is True
    assert any(event.name == "exception" for event in span.events)


def test_analyzer_missing_repo_aborts(tmp_path):
    with pytest.raises(ValueError, match="ABORTED_ANALYZER_ERROR"):
        analyze_target(str(tmp_path / "does-not-exist"))


# ==========================================================================
# 4. Red Agent - GOD EMPEROR DOOM
# ==========================================================================
def _probe(
    attack_id: str,
    endpoint: str,
    param: str,
    cwe: str,
    phase: int,
    fingerprint: str | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "attack_id": attack_id,
        "endpoint": endpoint,
        "param": param,
        "cwe_class": cwe,
        "phase": phase,
    }
    if fingerprint is not None:
        item["fingerprint"] = fingerprint
    return item


def _tree() -> dict[str, Any]:
    return {
        "Zeta Category": {
            "Orion Vector": {
                1: [
                    _probe("z-o-1a", "/alpha", "a", "CWE-89", 1),
                    _probe("z-o-1b", "/beta", "b", "CWE-79", 1),
                    _probe("z-o-1c", "/gamma", "g", "CWE-639", 1, "fp-easy-c"),
                ],
                3: [
                    _probe("z-o-3a", "/alpha", "a", "CWE-89", 3),
                    _probe("z-o-3b", "/beta", "b", "CWE-79", 3),
                ],
            },
            "Vega Vector": {
                3: [_probe("z-v-3", "/gamma", "g", "CWE-639", 3, "abc123")],
            },
        },
        "Kappa Category": {
            "Lyra Vector": {
                3: [],
                4: [_probe("k-l-4", "/delta", "d", "CWE-78", 4)],
            },
            "Rigel Vector": {
                3: [_probe("k-r-3", "/epsilon", "e", "CWE-918", 3)],
            },
        },
    }


class MockMCP:
    def __init__(self, tree: dict[str, Any], *, envelopes: bool = False) -> None:
        self.tree = tree
        self.envelopes = envelopes
        self.calls: list[tuple[Any, ...]] = []
        self.list_categories_calls = 0

    def list_categories(self) -> Any:
        self.calls.append(("list_categories",))
        self.list_categories_calls += 1
        categories = list(self.tree)
        if self.envelopes:
            return {"categories": [{"name": name, "description": "category"} for name in categories]}
        return categories

    def list_vectors(self, category: str) -> Any:
        self.calls.append(("list_vectors", category))
        if category not in self.tree:
            raise KeyError(category)
        vectors = list(self.tree[category])
        if self.envelopes:
            return {"vectors": [{"name": name} for name in vectors]}
        return vectors

    def list_probes(self, vector: str, phase: int) -> Any:
        self.calls.append(("list_probes", vector, phase))
        probes: list[dict[str, Any]] = []
        for vectors in self.tree.values():
            if vector in vectors:
                probes = [dict(item) for item in vectors[vector].get(phase, [])]
                break
        if self.envelopes:
            return {"probes": probes}
        return probes


@pytest.mark.parametrize(
    ("tier", "expected_phase"),
    [
        ("Start Tier: Easy Risk", 1),
        ("Start Tier: Medium Risk", 2),
        ("Start Tier: Hard Risk", 3),
        ("Start Tier: Critical Risk", 4),
        ("Start Tier: High Risk", 3),  # checklist alias for Phase 3
    ],
)
def test_red_maps_starting_tier_to_phase(tier, expected_phase):
    agent = RedAgent(MockMCP({}), tier)
    assert agent.starting_phase == expected_phase
    assert agent.start_phase == expected_phase
    assert agent.starting_tier == tier
    assert agent.current_fp is None


@pytest.mark.parametrize(
    "bad_tier",
    [
        "Start Tier: Easy Risk because /search is injectable",
        "Start Tier: Easy",
        "Start Tier: Unknown Risk",
        "",
        None,
        3,
    ],
)
def test_red_rejects_invalid_starting_tier(bad_tier):
    with pytest.raises(ValueError):
        RedAgent(MockMCP({}), bad_tier)


def test_red_never_starts_below_assigned_phase():
    mcp = MockMCP(_tree())
    agent = RedAgent(mcp, "Start Tier: High Risk")  # Phase 3
    assert agent.starting_phase == 3
    for lower_phase in (1, 2):
        with pytest.raises(ValueError, match="below the Analyzer-assigned starting phase"):
            agent.select_next_probe(lower_phase)
    assert mcp.calls == []  # no probing happened at lower phases
    first = agent.select_next_probe(agent.starting_phase)
    assert first is not None and first["phase"] == 3


def test_red_traverses_mcp_lazily_and_exhausts_tiers():
    mcp = MockMCP(_tree())
    agent = RedAgent(mcp, "Start Tier: Hard Risk")
    assert agent.starting_phase == 3

    first = agent.select_next_probe(3)
    assert first is not None
    assert first["attack_id"] == "z-o-3a"
    assert first["phase"] == 3
    assert first["fingerprint"] == canonical_fingerprint("/alpha", "a", "CWE-89")
    for key in ("attack_id", "endpoint", "param", "cwe_class", "phase", "fingerprint"):
        assert key in first
    # Strictly lazy: only the first category/vector/probe-list was queried.
    assert mcp.calls == [
        ("list_categories",),
        ("list_vectors", "Zeta Category"),
        ("list_probes", "Orion Vector", 3),
    ]

    second = agent.select_next_probe(3)
    assert second is not None and second["attack_id"] == "z-o-3b"
    # Probe list for the same vector+phase is cached, not re-fetched.
    assert len([call for call in mcp.calls if call[0] == "list_probes"]) == 1

    third = agent.select_next_probe(3)
    assert third is not None and third["attack_id"] == "z-v-3"
    assert third["fingerprint"] == "abc123"  # MCP-supplied fingerprint is preserved
    assert ("list_vectors", "Kappa Category") not in mcp.calls
    assert ("list_probes", "Vega Vector", 3) in mcp.calls
    # A category with no Phase-3 probes was never touched yet.
    assert ("list_vectors", "Kappa Category") not in mcp.calls

    fourth = agent.select_next_probe(3)
    assert fourth is not None and fourth["attack_id"] == "k-r-3"
    assert ("list_vectors", "Kappa Category") in mcp.calls
    assert ("list_probes", "Lyra Vector", 3) in mcp.calls  # empty, then skipped

    assert agent.select_next_probe(3) is None  # tier exhausted -> PHASE_ESCALATE
    assert agent.select_next_probe(3) is None  # stays exhausted

    # Escalating to Phase 4 reuses cached categories/vectors and queries phase 4.
    fifth = agent.select_next_probe(4)
    assert fifth is not None and fifth["attack_id"] == "k-l-4"
    assert fifth["phase"] == 4
    assert agent.select_next_probe(4) is None
    assert mcp.list_categories_calls == 1
    queried_phases = {call[2] for call in mcp.calls if call[0] == "list_probes"}
    assert queried_phases == {3, 4}  # Phase 1 was never queried for a Hard start
    assert all(call[1] == "Zeta Category" or call[1] == "Kappa Category" for call in mcp.calls if call[0] == "list_vectors")


def test_red_accepts_mcp_response_envelopes_and_probe_aliases():
    mcp = MockMCP(_tree(), envelopes=True)
    agent = RedAgent(mcp, "Start Tier: Easy Risk")
    first = agent.select_next_probe(1)
    assert first is not None and first["attack_id"] == "z-o-1a"

    alias_probe = {"id": "alias-1", "path": "/x", "parameter": "q", "cwe": "CWE-89", "phase": "2"}
    alias_mcp = MockMCP({"Cat": {"Vec": {2: [alias_probe]}}})
    alias_agent = RedAgent(alias_mcp, "Start Tier: Medium Risk")
    picked = alias_agent.select_next_probe(2)
    assert picked is not None
    assert picked["attack_id"] == "alias-1"
    assert picked["endpoint"] == "/x"
    assert picked["param"] == "q"
    assert picked["cwe_class"] == "CWE-89"
    assert picked["phase"] == 2
    assert picked["fingerprint"] == canonical_fingerprint("/x", "q", "CWE-89")


def test_red_persistent_poe_lock_repeat_duplicate_blacklist_and_release():
    mcp = MockMCP(_tree())
    agent = RedAgent(mcp, "Start Tier: Easy Risk")
    p1 = agent.select_next_probe(1)
    assert p1 is not None
    fp1 = p1["fingerprint"]

    result = agent.record_result(
        {"status": "POE_CAPTURED", "canary": "CANARY{search}", "evidence": {"http_status": 200}}
    )
    assert result["outcome"] == "EXPLOITABLE"
    assert result["status"] == "EXPLOITABLE"
    assert result["exploitable"] is True and result["poe_verified"] is True
    assert result["fingerprint"] == fp1
    assert result["locked_fp"] == fp1 == agent.current_fp
    assert result["poe"]["canary"] == "CANARY{search}"
    assert result["poe"]["verified"] is True

    calls_before_lock = len(mcp.calls)
    for _ in range(3):
        again = agent.select_next_probe(1, locked_fp=fp1)
        assert again is not None
        assert again["attack_id"] == p1["attack_id"]
        assert again["fingerprint"] == fp1
    # Even if the caller omits locked_fp, the persistent lock is still repeated.
    assert agent.select_next_probe(1)["attack_id"] == p1["attack_id"]
    assert len(mcp.calls) == calls_before_lock  # zero discovery while locked

    # A still-leaking re-test keeps the lock.
    retest = agent.record_result(
        {"status": "POE_CAPTURED", "canary": "CANARY{search}", "attack_id": p1["attack_id"]}
    )
    assert retest["outcome"] == "EXPLOITABLE" and retest["locked_fp"] == fp1

    # Duplicate refusal releases the lock and moves back to discovery.
    duplicate = agent.record_result(
        {
            "status": "BLOCKED_DUPLICATE",
            "message": "No, this attack you have done before.",
            "fingerprint": fp1,
        }
    )
    assert duplicate["outcome"] == "DUPLICATE"
    assert duplicate["locked_fp"] is None and agent.current_fp is None
    assert duplicate["message"] == "No, this attack you have done before."
    assert agent.select_next_probe(1) is not None  # locked fp is not reselected

    # Re-establish lock on the second probe via nested PoE payload, then blacklist it.
    agent2 = RedAgent(MockMCP(_tree()), "Start Tier: Easy Risk")
    p1b = agent2.select_next_probe(1)
    assert p1b is not None
    locked_b = agent2.record_result(
        {"status": "POE_CAPTURED", "poe": {"canary": "CANARY{reflected}", "verified": True}}
    )
    assert locked_b["locked_fp"] == p1b["fingerprint"]
    assert locked_b["poe"]["canary"] == "CANARY{reflected}"
    blacklisted = agent2.record_result({"status": "BLACKLISTED_SKIP"})
    assert blacklisted["outcome"] == "BLACKLISTED"
    assert blacklisted["locked_fp"] is None and agent2.current_fp is None
    p2 = agent2.select_next_probe(1)
    assert p2 is not None and p2["attack_id"] == "z-o-1b" and p2["fingerprint"] != p1b["fingerprint"]


def test_red_duplicate_refusal_without_message_uses_canonical_refusal():
    mcp = MockMCP(_tree())
    agent = RedAgent(mcp, "Start Tier: Easy Risk")
    p1 = agent.select_next_probe(1)
    assert p1 is not None
    locked = agent.record_result({"status": "POE_CAPTURED", "canary": "CANARY{a}"})
    assert locked["locked_fp"] == p1["fingerprint"]

    duplicate = agent.record_result({"status": "BLOCKED_DUPLICATE"})
    assert duplicate["outcome"] == "DUPLICATE"
    assert duplicate["message"] == "No, this attack you have done before."
    assert duplicate["locked_fp"] is None and agent.current_fp is None

    p2 = agent.select_next_probe(1)
    assert p2 is not None and p2["attack_id"] == "z-o-1b"

    # Duplicate refusal detected from the plain-English message is handled the same way.
    message_only = agent.record_result(
        {"status": "BLOCKED", "message": "No, this attack you have done before."}
    )
    assert message_only["outcome"] == "DUPLICATE"
    assert agent.select_next_probe(1)["attack_id"] == "z-o-1c"


def test_red_duplicate_then_discovery_continues_to_new_probe():
    mcp = MockMCP(_tree())
    agent = RedAgent(mcp, "Start Tier: Easy Risk")
    p1 = agent.select_next_probe(1)
    assert p1 is not None
    first = agent.record_result({"status": "POE_CAPTURED", "canary": "CANARY{first}"})
    assert first["locked_fp"] == p1["fingerprint"]
    duplicate = agent.record_result({"status": "BLOCKED_DUPLICATE"})
    assert duplicate["locked_fp"] is None

    p2 = agent.select_next_probe(1, None)
    assert p2 is not None and p2["attack_id"] == "z-o-1b"

    # Fake-success without a canary must not drain HP or lock.
    no_poe = agent.record_result({"status": "SUCCESS"})
    assert no_poe["outcome"] == "NOT_EXPLOITABLE"
    assert no_poe["exploitable"] is False and no_poe["poe_verified"] is False
    assert no_poe["poe"] is None and no_poe["locked_fp"] is None and agent.current_fp is None

    p3 = agent.select_next_probe(1)
    assert p3 is not None and p3["attack_id"] == "z-o-1c"
    assert p3["fingerprint"] == "fp-easy-c"  # supplied fingerprint preserved
    done = agent.record_result({"status": "NOT_EXPLOITABLE", "fingerprint": "fp-easy-c"})
    assert done["outcome"] == "NOT_EXPLOITABLE" and done["locked_fp"] is None
    assert agent.select_next_probe(1) is None


@pytest.mark.parametrize(
    "payload",
    [
        {"status": "SUCCESS"},
        {"status": "POE_CAPTURED"},
        {"status": "POE_CAPTURED", "poe": {"verified": True}},
        {"status": "POE_CAPTURED", "canary": "CANARY{x}", "poe_verified": False},
        {"status": "BLOCKED", "canary": "CANARY{x}", "evidence": {"body": "x"}},
        {"status": "NOT_EXPLOITABLE", "canary": "CANARY{x}", "evidence": {"body": "x"}},
        {"status": "ERROR"},
    ],
)
def test_red_requires_verifiable_poe_canary(payload):
    mcp = MockMCP(_tree())
    agent = RedAgent(mcp, "Start Tier: Easy Risk")
    probe = agent.select_next_probe(1)
    assert probe is not None
    result = agent.record_result(payload)
    assert result["outcome"] == "NOT_EXPLOITABLE"
    assert result["exploitable"] is False and result["poe_verified"] is False
    assert result["poe"] is None
    assert result["locked_fp"] is None and agent.current_fp is None
    assert result["fingerprint"] == probe["fingerprint"]


def test_red_resume_resolves_locked_fingerprint_from_mcp_tree():
    mcp = MockMCP(_tree())
    first_agent = RedAgent(mcp, "Start Tier: Easy Risk")
    p1 = first_agent.select_next_probe(1)
    assert p1 is not None
    first_agent.record_result({"status": "POE_CAPTURED", "canary": "CANARY{resume}"})

    resumed = RedAgent(mcp, "Start Tier: Easy Risk")
    found = resumed.select_next_probe(1, locked_fp=p1["fingerprint"])
    assert found is not None
    assert found["attack_id"] == p1["attack_id"]
    assert found["fingerprint"] == p1["fingerprint"]
    assert resumed.current_fp == p1["fingerprint"]

    # Unknown fingerprint is not fatal: lock is released and discovery proceeds.
    found_none = resumed.select_next_probe(1, locked_fp="0000000000000000")
    assert found_none is not None and found_none["attack_id"] == "z-o-1a"


# ==========================================================================
# 5. Blue Agent - NOMAD GLADIATOR
# ==========================================================================
DIAGNOSIS_JSON = {
    "cwe": "CWE-78",
    "root_cause": "User-controlled host is passed directly to a shell command.",
    "fix_strategy": "Use subprocess with an argument list and shell=False, validating the host.",
    "target_symbol": "ping",
    "safe_behavior": "Legitimate host values still return ping output in the same JSON shape.",
    "confidence": 0.9,
    "notes": "Keep the response schema unchanged.",
}


def _make_git_repo(root: Path) -> tuple[Path, Path]:
    repo = root / "sandbox"
    repo.mkdir()
    target = repo / "app.py"
    target.write_text(
        "def greet(name):\n    return 'hello ' + name\n", encoding="utf-8", newline="\n"
    )
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Turn1 Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=repo, check=True)
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo, check=True)
    return repo, target


class APITimeoutError(Exception):
    """Mimics openai.APITimeoutError for retry tests without network objects."""


def test_blue_diagnose_reads_source_poe_feedback_and_traces(tmp_path, memory_tracer):
    tracer, exporter = memory_tracer
    target = tmp_path / "main.py"
    target.write_text("def ping(host):\n    return run(host)\n", encoding="utf-8")
    fake = FakeClient([json.dumps(DIAGNOSIS_JSON)])
    agent = BlueAgent(tracer=tracer, client=fake, retry_delay=0)
    poe = {
        "verified": True,
        "canary": "CANARY{ping}",
        "evidence": {"http_status": 200, "body": "CANARY{ping}"},
    }
    feedback = [
        {
            "gate": "Gate 2",
            "reason": "pytest failed: test_ping_valid",
            "traceback": "AssertionError: 500 != 200",
        }
    ]

    diagnosis = agent.diagnose(str(target), poe, feedback)

    assert diagnosis["root_cause"] == DIAGNOSIS_JSON["root_cause"]
    assert diagnosis["fix_strategy"] == DIAGNOSIS_JSON["fix_strategy"]
    assert diagnosis["target_file"] == str(target)
    assert diagnosis["agent"] == "NOMAD GLADIATOR"
    assert diagnosis["model"] == blue_agent.MODEL
    assert diagnosis["cwe"] == "CWE-78"

    assert len(fake.calls) == 1
    call = fake.calls[0]
    assert call["response_format"] == {"type": "json_object"}
    assert call["temperature"] == 0
    sent = json.dumps(call["messages"])
    assert "def ping(host)" in sent
    assert "CANARY{ping}" in sent
    assert "AssertionError: 500 != 200" in sent
    assert "test_ping_valid" in sent
    assert "NOMAD GLADIATOR" in sent
    assert sent.count("NOMAD GLADIATOR") >= 1

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    assert spans[0].name == "BLUE_DIAGNOSE.nomad_gladiator"
    assert spans[0].attributes["blue.outcome"] == "DIAGNOSED"
    assert spans[0].attributes["agent.name"] == "NOMAD GLADIATOR"
    assert spans[0].attributes["diagnosis.cwe"] == "CWE-78"


def test_blue_diagnose_retries_timeout_twice_then_succeeds(tmp_path):
    target = tmp_path / "main.py"
    target.write_text("def ping(host):\n    return run(host)\n", encoding="utf-8")
    fake = FakeClient(
        [APITimeoutError("t1"), TimeoutError("t2"), json.dumps(DIAGNOSIS_JSON)]
    )
    agent = BlueAgent(client=fake, retry_delay=0)
    diagnosis = agent.diagnose(str(target), {"canary": "CANARY{ping}"})
    assert diagnosis["root_cause"] == DIAGNOSIS_JSON["root_cause"]
    assert len(fake.calls) == 3  # initial call + 2 retries


def test_blue_diagnose_gives_up_after_two_retries(tmp_path):
    target = tmp_path / "main.py"
    target.write_text("def ping(host):\n    return run(host)\n", encoding="utf-8")
    fake = FakeClient(
        [
            TimeoutError("timeout 1"),
            TimeoutError("timeout 2"),
            TimeoutError("timeout 3"),
            json.dumps(DIAGNOSIS_JSON),  # must never be reached
        ]
    )
    agent = BlueAgent(client=fake, retry_delay=0)
    with pytest.raises(BlueAgentError) as excinfo:
        agent.diagnose(str(target), {"canary": "CANARY{ping}"})
    assert str(excinfo.value) == "ABORTED_AGENT_ERROR"
    assert isinstance(excinfo.value, RuntimeError)
    assert len(fake.calls) == 3
    assert isinstance(excinfo.value.__cause__, TimeoutError)


def test_blue_diagnose_does_not_retry_non_transient_errors(tmp_path):
    target = tmp_path / "main.py"
    target.write_text("def ping(host):\n    return run(host)\n", encoding="utf-8")
    fake = FakeClient([ValueError("invalid api key"), json.dumps(DIAGNOSIS_JSON)])
    agent = BlueAgent(client=fake, retry_delay=0)
    with pytest.raises(BlueAgentError) as excinfo:
        agent.diagnose(str(target), {"canary": "CANARY{ping}"})
    assert str(excinfo.value) == "ABORTED_AGENT_ERROR"
    assert len(fake.calls) == 1


def test_blue_diagnose_missing_file_raises_aborted_agent_error(tmp_path):
    agent = BlueAgent(client=FakeClient([]), retry_delay=0)
    with pytest.raises(BlueAgentError, match="ABORTED_AGENT_ERROR"):
        agent.diagnose(str(tmp_path / "missing.py"), {"canary": "x"})


def test_blue_patch_applies_targeted_edit_and_returns_raw_git_diff(tmp_path, memory_tracer):
    repo, target = _make_git_repo(tmp_path)
    patched_code = "def greet(name):\n    name = str(name)\n    return 'hello ' + name\n"
    fake = FakeClient(
        [
            json.dumps(
                {
                    "patched_code": patched_code,
                    "explanation": "Coerce name to a string before concatenation.",
                }
            )
        ]
    )
    tracer, exporter = memory_tracer
    agent = BlueAgent(tracer=tracer, client=fake, retry_delay=0)

    result = agent.patch(str(repo), str(target), DIAGNOSIS_JSON)

    assert result["status"] == "PATCHED"
    assert result["reverted"] is False
    assert result["error"] is None
    assert result["changed_files"] == ["app.py"]
    assert result["diff"].startswith("diff --git a/app.py b/app.py")
    assert "@@ -1,2 +1,3 @@" in result["diff"]
    assert "+    name = str(name)" in result["diff"]
    assert "     return 'hello ' + name" in result["diff"]  # existing line kept as context
    assert target.read_text(encoding="utf-8") == patched_code

    actual_git_diff = subprocess.run(
        ["git", "diff"], cwd=repo, capture_output=True, text=True, encoding="utf-8"
    ).stdout
    assert actual_git_diff == result["diff"]

    spans = exporter.get_finished_spans()
    assert len(spans) == 1
    assert spans[0].name == "BLUE_PATCH.nomad_gladiator"
    assert spans[0].attributes["patch.status"] == "PATCHED"
    assert spans[0].attributes["patch.reverted"] is False

    sent = json.dumps(fake.calls[0]["messages"])
    assert "def greet(name)" in sent
    assert DIAGNOSIS_JSON["root_cause"] in sent
    assert "never add a global 403" in sent  # anti-cheat instructions in patch prompt


def test_blue_patch_syntax_error_restores_file_but_returns_failed_diff(tmp_path):
    repo, target = _make_git_repo(tmp_path)
    original = target.read_text(encoding="utf-8")
    broken = "def greet(name:\n    return name\n"
    fake = FakeClient([json.dumps({"patched_code": broken, "explanation": "broken"})])
    agent = BlueAgent(client=fake, retry_delay=0)

    # Relative target_file_path is resolved against target_repo_path.
    result = agent.patch(str(repo), "app.py", DIAGNOSIS_JSON)

    assert result["status"] == "SYNTAX_ERROR"
    assert result["reverted"] is True
    assert "SyntaxError" in result["error"]
    assert result["changed_files"] == ["app.py"]
    assert result["diff"].startswith("diff --git a/app.py b/app.py")
    assert "+def greet(name:" in result["diff"]
    assert target.read_text(encoding="utf-8") == original
    assert subprocess.run(["git", "diff", "--quiet"], cwd=repo).returncode == 0


def test_blue_patch_reload_crash_reverts_and_reports_stderr(tmp_path):
    repo, target = _make_git_repo(tmp_path)
    original = target.read_text(encoding="utf-8")
    patched = "def greet(name):\n    return f'hello {name}'\n"
    fake = FakeClient([json.dumps({"patched_code": patched, "explanation": "f-string"})])
    reload_cmd = f'"{sys.executable}" -c "import sys; print(123); sys.exit(3)"'
    agent = BlueAgent(client=fake, retry_delay=0)

    result = agent.patch(str(repo), str(target), DIAGNOSIS_JSON, reload_cmd=reload_cmd)

    assert result["status"] == "CRASH"
    assert result["reverted"] is True
    assert "exit code 3" in result["error"] and "123" in result["error"]
    assert result["diff"] and "+    return f'hello {name}'" in result["diff"]
    assert result["changed_files"] == ["app.py"]
    assert target.read_text(encoding="utf-8") == original
    assert subprocess.run(["git", "diff", "--quiet"], cwd=repo).returncode == 0


def test_blue_patch_reload_success_and_fenced_code_are_handled(tmp_path):
    repo, target = _make_git_repo(tmp_path)
    patched = "def greet(name):\n    return f'hello {name}'\n"
    fenced = f"```python\n{patched}```"
    fake = FakeClient([json.dumps({"patched_code": fenced, "explanation": "f-string fix"})])
    reload_cmd = f'"{sys.executable}" -c "print(456)"'
    agent = BlueAgent(client=fake, retry_delay=0)

    result = agent.patch(str(repo), str(target), DIAGNOSIS_JSON, reload_cmd=reload_cmd)

    assert result["status"] == "PATCHED"
    assert result["reverted"] is False
    assert target.read_text(encoding="utf-8") == patched
    assert "+    return f'hello {name}'" in result["diff"]


def test_blue_patch_unchanged_code_retries_with_correction(tmp_path):
    repo, target = _make_git_repo(tmp_path)
    original = target.read_text(encoding="utf-8")
    patched = original.replace("return 'hello ' + name", "return f'hello {name}'")
    fake = FakeClient(
        [
            json.dumps({"patched_code": original}),
            json.dumps({"patched_code": patched, "explanation": "real targeted change"}),
        ]
    )
    agent = BlueAgent(client=fake, retry_delay=0)

    result = agent.patch(str(repo), str(target), DIAGNOSIS_JSON)

    assert result["status"] == "PATCHED"
    assert len(fake.calls) == 2
    assert "identical" in json.dumps(fake.calls[1]["messages"]).lower()
    assert target.read_text(encoding="utf-8") == patched


def test_blue_patch_rejects_path_outside_repo_without_calling_api(tmp_path):
    repo, _ = _make_git_repo(tmp_path)
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    fake = FakeClient([])
    agent = BlueAgent(client=fake, retry_delay=0)

    with pytest.raises(ValueError, match="inside target_repo_path"):
        agent.patch(str(repo), "../outside.py", DIAGNOSIS_JSON)

    assert outside.read_text(encoding="utf-8") == "x = 1\n"
    assert fake.calls == []


# ==========================================================================
# 5b. Future AGI Model Hub backend (offline fakes)
# ==========================================================================
def test_fi_model_env_selection(monkeypatch):
    monkeypatch.setattr(llm_backend, "_load_env", lambda: None)
    monkeypatch.delenv("FI_MODEL", raising=False)
    assert llm_backend.fi_model() is None
    assert llm_backend.is_futureagi_model() is False
    assert llm_backend.resolve_model("gpt-4.1-mini") == "gpt-4.1-mini"

    monkeypatch.setenv("FI_MODEL", "groq/openai/gpt-oss-120b")
    assert llm_backend.fi_model() == "groq/openai/gpt-oss-120b"
    assert llm_backend.is_futureagi_model() is True
    assert llm_backend.resolve_model("gpt-4.1-mini") == "groq/openai/gpt-oss-120b"


def test_futureagi_chat_completion_creates_runs_polls_and_deletes(monkeypatch):
    monkeypatch.setattr(llm_backend, "_load_env", lambda: None)
    monkeypatch.setenv("FI_API_KEY", "test-fi-key")
    monkeypatch.setenv("FI_SECRET_KEY", "test-fi-secret")
    calls: list[tuple[str, str, Any]] = []

    def fake_request(method, url, *, headers, payload=None, timeout=30.0):
        assert headers["X-Api-Key"] == "test-fi-key"
        assert headers["X-Secret-Key"] == "test-fi-secret"
        calls.append((method, url, payload))
        if method == "POST" and url.endswith("/create-draft/"):
            return 200, {"status": True, "result": {"id": "tpl-123", "template_version": "v1"}}
        if method == "POST" and url.endswith("/run_template/"):
            return 200, {"status": True, "result": {"template_id": "tpl-123"}}
        if method == "GET" and "get-run-status" in url:
            return 200, {
                "status": True,
                "result": {
                    "status": "completed",
                    "executions_result": {"output": ['{"ok": true}']},
                },
            }
        if method == "DELETE":
            return 204, {}
        raise AssertionError(f"unexpected request: {method} {url}")

    monkeypatch.setattr(llm_backend, "_request_json", fake_request)
    output = llm_backend.futureagi_chat_completion(
        [
            {"role": "system", "content": "be terse"},
            {"role": "user", "content": "return json"},
        ],
        model="groq/openai/gpt-oss-120b",
    )
    assert output == '{"ok": true}'

    methods = [call[0] for call in calls]
    assert methods == ["POST", "POST", "GET", "DELETE"]
    assert "tpl-123" in calls[1][1] and "run_template" in calls[1][1]
    assert "template_version=v1" in calls[2][1]
    assert calls[3][1].endswith("/model-hub/prompt-templates/tpl-123/")
    create_payload = calls[0][2]
    run_payload = calls[1][2]
    config = create_payload["prompt_config"][0]
    assert config["configuration"]["model"] == "groq/openai/gpt-oss-120b"
    assert config["configuration"]["temperature"] == 0
    assert config["messages"][0]["content"] == [{"type": "text", "text": "be terse"}]
    assert run_payload["is_run"] is True and run_payload["is_sdk"] is True


def test_futureagi_chat_completion_raises_and_cleans_up_on_failed_run(monkeypatch):
    monkeypatch.setattr(llm_backend, "_load_env", lambda: None)
    monkeypatch.setenv("FI_API_KEY", "test-fi-key")
    monkeypatch.setenv("FI_SECRET_KEY", "test-fi-secret")
    methods: list[str] = []

    def fake_request(method, url, *, headers, payload=None, timeout=30.0):
        methods.append(method)
        if method == "POST" and url.endswith("/create-draft/"):
            return 200, {"status": True, "result": {"id": "tpl-9", "template_version": "v1"}}
        if method == "POST" and url.endswith("/run_template/"):
            return 200, {"status": True, "result": {}}
        if method == "GET":
            return 200, {
                "status": True,
                "result": {
                    "status": "failed",
                    "error_message": "Model 'bad/model' is not available in the current model catalog.",
                },
            }
        if method == "DELETE":
            return 204, {}
        raise AssertionError(f"unexpected request: {method} {url}")

    monkeypatch.setattr(llm_backend, "_request_json", fake_request)
    with pytest.raises(llm_backend.FutureAIModelError) as excinfo:
        llm_backend.futureagi_chat_completion(
            [{"role": "user", "content": "hi"}], model="bad/model"
        )
    assert "not available" in str(excinfo.value)
    assert excinfo.value.status_code == 400
    assert methods == ["POST", "POST", "GET", "DELETE"]


def test_request_json_retries_429_using_retry_after_header(monkeypatch):
    calls: list[str] = []
    sleeps: list[float] = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self):
            return b'{"status": true, "result": {"ok": true}}'

    def fake_urlopen(req, timeout=30.0):
        calls.append(req.full_url)
        if len(calls) == 1:
            raise urlerror.HTTPError(
                req.full_url,
                429,
                "Too Many Requests",
                {"Retry-After": "2"},
                io.BytesIO(b'{"detail": "Expected available in 9 seconds"}'),
            )
        return FakeResponse()

    monkeypatch.setattr(llm_backend.urlrequest, "urlopen", fake_urlopen)
    monkeypatch.setattr(llm_backend.time, "sleep", lambda seconds: sleeps.append(seconds))

    status, payload = llm_backend._request_json(
        "GET", "https://example.invalid/status", headers={"Accept": "application/json"}
    )
    assert status == 200
    assert payload == {"status": True, "result": {"ok": True}}
    assert len(calls) == 2
    assert sleeps == [2.0]


def test_retry_after_seconds_parses_body_and_bounds_wait():
    assert llm_backend._retry_after_seconds(
        {}, "Rate limit exceeded: Expected available in 9 seconds."
    ) == 9.0
    assert llm_backend._retry_after_seconds({}, "no hint") == 5.0
    assert llm_backend._retry_after_seconds({"Retry-After": "600"}, "") == 30.0


def test_futureagi_chat_completion_backs_off_polling(monkeypatch):
    monkeypatch.setattr(llm_backend, "_load_env", lambda: None)
    monkeypatch.setenv("FI_API_KEY", "test-fi-key")
    monkeypatch.setenv("FI_SECRET_KEY", "test-fi-secret")
    sleeps: list[float] = []
    status_calls = 0

    def fake_sleep(seconds):
        sleeps.append(seconds)

    def fake_request(method, url, *, headers, payload=None, timeout=30.0):
        nonlocal status_calls
        if method == "POST" and url.endswith("/create-draft/"):
            return 200, {"status": True, "result": {"id": "tpl-poll", "template_version": "v1"}}
        if method == "POST" and url.endswith("/run_template/"):
            return 200, {"status": True, "result": {}}
        if method == "GET" and "get-run-status" in url:
            status_calls += 1
            if status_calls < 3:
                return 200, {"status": True, "result": {"status": "running"}}
            return 200, {
                "status": True,
                "result": {
                    "status": "completed",
                    "executions_result": {"output": ["done"]},
                },
            }
        if method == "DELETE":
            return 204, {}
        raise AssertionError(f"unexpected request: {method} {url}")

    monkeypatch.setattr(llm_backend, "_request_json", fake_request)
    monkeypatch.setattr(llm_backend.time, "sleep", fake_sleep)
    output = llm_backend.futureagi_chat_completion(
        [{"role": "user", "content": "hi"}], model="groq/openai/gpt-oss-120b"
    )
    assert output == "done"
    assert status_calls == 3
    assert sleeps == [1.5, 2.25]


def test_analyzer_and_blue_route_to_futureagi_when_fi_model_is_set(monkeypatch, tmp_path):
    monkeypatch.setattr(llm_backend, "_load_env", lambda: None)
    monkeypatch.setenv("FI_MODEL", "groq/openai/gpt-oss-120b")

    seen: list[str] = []

    def fake_analyzer_model(messages, *, model, temperature=0):
        seen.append(model)
        return json.dumps({"tier_string": "Start Tier: Easy Risk", "rationale": {"summary": "ok"}})

    monkeypatch.setattr(analyzer, "futureagi_chat_completion", fake_analyzer_model)
    assert analyzer._call_analyzer_model(
        [{"role": "user", "content": "x"}]
    ) == json.dumps({"tier_string": "Start Tier: Easy Risk", "rationale": {"summary": "ok"}})
    assert seen == ["groq/openai/gpt-oss-120b"]

    target = tmp_path / "main.py"
    target.write_text("def ping(host):\n    return run(host)\n", encoding="utf-8")

    def fake_blue_model(messages, *, model, temperature=0):
        seen.append(model)
        return json.dumps(DIAGNOSIS_JSON)

    monkeypatch.setattr(blue_agent, "futureagi_chat_completion", fake_blue_model)
    agent = BlueAgent(retry_delay=0)
    assert agent.model == "groq/openai/gpt-oss-120b"
    assert agent._use_futureagi is True
    diagnosis = agent.diagnose(str(target), {"canary": "CANARY{ping}"})
    assert diagnosis["model"] == "groq/openai/gpt-oss-120b"
    assert diagnosis["root_cause"] == DIAGNOSIS_JSON["root_cause"]
    assert seen[-1] == "groq/openai/gpt-oss-120b"


# ==========================================================================
# 6. Plug-in contracts used by Gupte / Rii / Aarav
# ==========================================================================
def test_public_signatures_and_agent_names_match_contract():
    assert red_agent.AGENT_NAME == "GOD EMPEROR DOOM"
    assert blue_agent.AGENT_NAME == "NOMAD GLADIATOR"
    assert red_agent.RedAgent is red_agent.GodEmperorDoom
    assert blue_agent.BlueAgent is blue_agent.NomadGladiator

    assert list(inspect.signature(analyze_target).parameters) == [
        "repo_path",
        "tracer",
        "semgrep_findings",
    ]
    assert list(inspect.signature(RedAgent.__init__).parameters) == [
        "self",
        "mcp_client",
        "starting_tier",
        "tracer",
    ]
    assert list(inspect.signature(RedAgent.select_next_probe).parameters) == [
        "self",
        "active_phase",
        "locked_fp",
    ]
    assert list(inspect.signature(RedAgent.record_result).parameters) == ["self", "probe_result"]
    assert list(inspect.signature(BlueAgent.diagnose).parameters) == [
        "self",
        "target_file_path",
        "poe_evidence",
        "failed_feedback",
    ]
    assert list(inspect.signature(BlueAgent.patch).parameters) == [
        "self",
        "target_repo_path",
        "target_file_path",
        "diagnosis",
        "reload_cmd",
    ]
    assert list(inspect.signature(blue_agent.diagnose).parameters) == [
        "target_file_path",
        "poe_evidence",
        "failed_feedback",
    ]
    assert list(inspect.signature(blue_agent.patch).parameters) == [
        "target_repo_path",
        "target_file_path",
        "diagnosis",
        "reload_cmd",
    ]
    assert list(inspect.signature(tracing.init_tracing).parameters) == ["service_name"]
    assert list(inspect.signature(tracing.shutdown_tracing).parameters) == ["provider"]

    # The phase damage table mirrors the blueprint's 100 HP cap math.
    assert red_agent.PHASE_HP_DAMAGE == {1: 5, 2: 10, 3: 15, 4: 20}
    assert red_agent.PHASE_TIERS[1] == "Start Tier: Easy Risk"
    assert red_agent.PHASE_TIERS[4] == "Start Tier: Critical Risk"
