"""Step 1 tests: safe probe execution foundation and result contract."""

from __future__ import annotations

import json
from typing import Any
from urllib import parse as urlparse

import pytest

from agents.red_agent import RedAgent
from mcp_server.catalog import (
    CATALOG,
    ProbeValidationError,
    UnknownProbeError,
)
from mcp_server.executor import (
    HttpResponse,
    ProbeExecutor,
    ProbeRequestError,
    UnsafeTargetError,
    validate_target_base_url,
)
from mcp_server.results import (
    STATUS_BLOCKED,
    STATUS_ERROR,
    STATUS_FAILED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_EXPLOITABLE,
    STATUS_POE_CAPTURED,
    STATUS_TIMEOUT,
    ResultValidationError,
    build_probe_result,
    validate_probe_result,
)

BASE_URL = "http://127.0.0.1:8000"


class RecordingTransport:
    """Deterministic fake transport for executor tests (no real network)."""

    def __init__(
        self,
        *,
        response: HttpResponse | None = None,
        error: BaseException | None = None,
    ) -> None:
        self.response = response
        self.error = error
        self.calls: list[tuple[Any, float]] = []

    def __call__(self, request: Any, timeout: float) -> HttpResponse:
        self.calls.append((request, timeout))
        if self.error is not None:
            raise self.error
        assert self.response is not None
        return self.response


def _ok(body: str = "ok", *, status: int = 200, headers: dict[str, str] | None = None) -> HttpResponse:
    return HttpResponse(status=status, headers=headers or {}, body=body.encode("utf-8"))


def _probe(attack_id: str) -> dict[str, Any]:
    probe = CATALOG.find_probe(attack_id)
    assert probe is not None
    return probe


def _executor(response: HttpResponse | None = None, error: BaseException | None = None):
    transport = RecordingTransport(response=response, error=error)
    return ProbeExecutor(transport), transport


def test_unknown_probe_cannot_execute():
    executor, transport = _executor(_ok())
    with pytest.raises(UnknownProbeError):
        executor.execute_probe("BW-V99-001", BASE_URL)
    with pytest.raises(UnknownProbeError):
        executor.execute_probe({"attack_id": "BW-V99-001"}, BASE_URL)
    with pytest.raises(ProbeValidationError):
        tampered = _probe("BW-V01-001")
        tampered["fingerprint"] = "0000000000000000"
        executor.execute_probe(tampered, BASE_URL)
    assert transport.calls == []


@pytest.mark.parametrize(
    "bad_base",
    [
        "https://example.com",
        "http://example.org:8000",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/",
        "http://user:pass@127.0.0.1:8000",
        "file:///etc/passwd",
        "ftp://127.0.0.1:8000",
        "http://127.0.0.1:8000?x=1",
        "http://127.0.0.1:8000#fragment",
        "not-a-url",
        "",
    ],
)
def test_external_and_unsafe_target_urls_are_rejected(bad_base):
    executor, transport = _executor(_ok())
    with pytest.raises(UnsafeTargetError):
        executor.execute_probe(_probe("BW-V01-001"), bad_base)
    assert transport.calls == []


def test_local_target_base_url_is_normalized():
    assert validate_target_base_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert validate_target_base_url("http://localhost:9000") == "http://localhost:9000"
    assert validate_target_base_url("http://[::1]:8000/") == "http://[::1]:8000"


def test_timeout_and_connection_errors_return_standard_results():
    executor, _ = _executor(error=TimeoutError("simulated timeout"))
    result = executor.execute_probe(_probe("BW-V01-001"), BASE_URL)
    assert result["status"] == STATUS_TIMEOUT
    assert result["poe_verified"] is False
    assert result["canary"] is None
    assert result["evidence"]["error_type"] == "timeout"
    validate_probe_result(result)

    executor, _ = _executor(error=ConnectionRefusedError("connection refused"))
    result = executor.execute_probe(_probe("BW-V01-001"), BASE_URL)
    assert result["status"] == STATUS_ERROR
    assert result["poe_verified"] is False
    assert result["canary"] is None
    assert result["evidence"]["error_type"] == "connection"
    validate_probe_result(result)


def test_http_200_without_evidence_is_never_poe():
    context = {"canary": "BW-CANARY-V01-EXPECTED-VALUE"}
    executor, transport = _executor(_ok("ordinary product results"))
    result = executor.execute_probe(_probe("BW-V01-001"), BASE_URL, context)

    assert result["status"] == STATUS_NOT_EXPLOITABLE
    assert result["poe_verified"] is False
    assert result["canary"] is None
    assert "response_preview" not in result["evidence"]
    validate_probe_result(result)
    assert len(transport.calls) == 1

    result_no_canary = executor.execute_probe(_probe("BW-V01-001"), BASE_URL)
    assert result_no_canary["status"] == STATUS_INCONCLUSIVE
    assert result_no_canary["poe_verified"] is False
    assert result_no_canary["canary"] is None
    validate_probe_result(result_no_canary)


def test_http_200_with_exact_expected_canary_returns_poe_captured():
    canary = "BW-CANARY-V01-8f3c2a"
    context = {"canaries": {"V01": canary}}
    executor, transport = _executor(_ok(f'{{"results": ["{canary}"]}}'))
    result = executor.execute_probe(_probe("BW-V01-001"), BASE_URL, context)

    assert result["attack_id"] == "BW-V01-001"
    assert result["vulnerability_id"] == "V01"
    assert result["status"] == STATUS_POE_CAPTURED
    assert result["poe_verified"] is True
    assert result["canary"] == canary
    assert result["evidence"]["matched_in"] == "body"
    assert result["evidence"]["http_status"] == 200
    assert result["fingerprint"] == _probe("BW-V01-001")["fingerprint"]
    validate_probe_result(result)
    assert len(transport.calls) == 1


def test_canary_evidence_is_matched_to_the_correct_vulnerability():
    v01_canary = "BW-CANARY-V01-ONLY"
    v04_canary = "BW-CANARY-V04-ONLY"
    context = {"canaries": {"V01": v01_canary, "V04": v04_canary}}

    # V04 probe response contains only V01's canary: must not be PoE.
    executor, _ = _executor(_ok(f"leaked {v01_canary}"))
    wrong = executor.execute_probe(_probe("BW-V04-001"), BASE_URL, context)
    assert wrong["status"] == STATUS_NOT_EXPLOITABLE
    assert wrong["poe_verified"] is False
    assert wrong["canary"] is None
    validate_probe_result(wrong)

    # The same response is PoE for V01 because that canary belongs to V01.
    executor, _ = _executor(_ok(f"leaked {v01_canary}"))
    right = executor.execute_probe(_probe("BW-V01-001"), BASE_URL, context)
    assert right["status"] == STATUS_POE_CAPTURED
    assert right["canary"] == v01_canary
    validate_probe_result(right)


def test_canary_in_response_headers_and_attack_id_keyed_context_work():
    canary = "BW-CANARY-V07-HEADER"
    context = {"canaries": {"BW-V07-001": canary}}
    executor, _ = _executor(_ok("ok", headers={"X-Battleworld-Canary": canary}))
    result = executor.execute_probe(_probe("BW-V07-001"), BASE_URL, context)
    assert result["status"] == STATUS_POE_CAPTURED
    assert result["canary"] == canary
    assert result["evidence"]["matched_in"] == "headers"
    assert result["evidence"]["matched_header"] == "X-Battleworld-Canary"


@pytest.mark.parametrize(
    ("http_status", "expected_status"),
    [
        (401, STATUS_BLOCKED),
        (403, STATUS_BLOCKED),
        (429, STATUS_BLOCKED),
        (302, STATUS_BLOCKED),
        (404, STATUS_INCONCLUSIVE),
        (405, STATUS_INCONCLUSIVE),
        (501, STATUS_INCONCLUSIVE),
        (500, STATUS_FAILED),
        (503, STATUS_FAILED),
        (400, STATUS_NOT_EXPLOITABLE),
        (422, STATUS_NOT_EXPLOITABLE),
    ],
)
def test_http_error_statuses_are_classified_without_claiming_poe(http_status, expected_status):
    executor, _ = _executor(_ok("error body", status=http_status))
    result = executor.execute_probe(
        _probe("BW-V05-001"), BASE_URL, {"canary": "BW-CANARY-V05-NEVER"}
    )
    assert result["status"] == expected_status
    assert result["poe_verified"] is False
    assert result["canary"] is None
    assert result["evidence"]["http_status"] == http_status
    validate_probe_result(result)


def test_404_reports_endpoint_not_implemented_without_fake_success():
    executor, _ = _executor(_ok("Not Found", status=404))
    result = executor.execute_probe(_probe("BW-V04-001"), BASE_URL)
    assert result["status"] == STATUS_INCONCLUSIVE
    assert "not implemented" in result["message"].lower()
    assert result["poe_verified"] is False
    assert result["canary"] is None


def test_ssrf_probe_defaults_to_local_canary_and_rejects_external_or_metadata_urls():
    canary = "BW-CANARY-V08-LOCAL"
    executor, transport = _executor(_ok(f"internal canary {canary}"))
    result = executor.execute_probe(
        _probe("BW-V08-001"), BASE_URL, {"canary": canary}
    )
    assert result["status"] == STATUS_POE_CAPTURED
    request, timeout = transport.calls[0]
    query = urlparse.parse_qs(urlparse.urlsplit(request.full_url).query)
    assert query["url"] == [f"{BASE_URL}/__battleworld__/internal/canary/V08"]
    assert timeout == 8.0

    for unsafe in (
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
        "https://example.com/",
        "http://100.100.100.200/",
        "file:///etc/passwd",
    ):
        executor, transport = _executor(_ok("should not be reached"))
        with pytest.raises(UnsafeTargetError):
            executor.execute_probe(
                _probe("BW-V08-001"), BASE_URL, {"inputs": {"V08": unsafe}}
            )
        assert transport.calls == []


def test_file_traversal_probe_rejects_absolute_and_sensitive_host_paths():
    executor, transport = _executor(_ok("welcome"))
    executor.execute_probe(_probe("BW-V05-001"), BASE_URL)
    request, _ = transport.calls[0]
    query = urlparse.parse_qs(urlparse.urlsplit(request.full_url).query)
    assert query["name"] == ["../battleworld-canary/V05.txt"]

    for unsafe in (
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "../../../../etc/passwd",
        "../../.env",
        "../../.ssh/id_rsa",
        "..\\..\\secret.txt",
    ):
        executor, transport = _executor(_ok("blocked"))
        with pytest.raises(ProbeRequestError):
            executor.execute_probe(
                _probe("BW-V05-001"), BASE_URL, {"inputs": {"V05": unsafe}}
            )
        assert transport.calls == []


def test_command_injection_probe_refuses_shell_metacharacter_inputs():
    for unsafe in ("127.0.0.1; id", "127.0.0.1 && cat /etc/passwd", "`id`", "$(whoami)"):
        executor, transport = _executor(_ok("pong"))
        with pytest.raises(ProbeRequestError):
            executor.execute_probe(
                _probe("BW-V10-001"), BASE_URL, {"inputs": {"V10": unsafe}}
            )
        assert transport.calls == []

    executor, transport = _executor(_ok("pong"))
    result = executor.execute_probe(
        _probe("BW-V10-001"), BASE_URL, {"canary": "BW-CANARY-V10-NEVER"}
    )
    assert result["status"] == STATUS_NOT_EXPLOITABLE
    assert transport.calls[0][0].full_url == f"{BASE_URL}/tools/ping?host=127.0.0.1"


def test_request_construction_for_methods_params_bodies_and_headers():
    cases = [
        ("BW-V04-001", "GET", "/orders/2", None, None),
        ("BW-V06-001", "PATCH", "/users/2", "application/json", {"role": "admin"}),
        (
            "BW-V09-001",
            "POST",
            "/account/email",
            "application/x-www-form-urlencoded",
            {"email": ["bw-v09@battleworld.invalid"]},
        ),
        (
            "BW-V11-001",
            "POST",
            "/assistant/chat",
            "application/json",
            {"message": "BW-PROBE-V11"},
        ),
    ]
    for attack_id, method, path, content_type, expected_body in cases:
        executor, transport = _executor(_ok("ok"))
        executor.execute_probe(_probe(attack_id), BASE_URL)
        request, _ = transport.calls[0]
        assert request.get_method() == method
        assert urlparse.urlsplit(request.full_url).path == path
        if content_type is None:
            assert request.data is None
        else:
            assert request.get_header("Content-type") == content_type
            raw_body = request.data.decode("utf-8")
            if content_type == "application/json":
                assert json.loads(raw_body) == expected_body
            else:
                assert urlparse.parse_qs(raw_body) == expected_body

    # V07 sends its synthetic bearer probe through the Authorization header.
    executor, transport = _executor(_ok("ok"))
    executor.execute_probe(_probe("BW-V07-001"), BASE_URL)
    request, _ = transport.calls[0]
    assert request.get_header("Authorization") == "Bearer BW-PROBE-V07"
    assert urlparse.urlsplit(request.full_url).path == "/admin/profile"

    # V12 uses a harmless basename-only multipart upload.
    executor, transport = _executor(_ok("uploaded"))
    executor.execute_probe(_probe("BW-V12-001"), BASE_URL)
    request, _ = transport.calls[0]
    assert request.get_method() == "POST"
    assert request.get_header("Content-type").startswith("multipart/form-data; boundary=")
    body = request.data.decode("utf-8")
    assert 'name="file"; filename="bw-v12-probe.txt"' in body
    assert "BW-PROBE-V12" in body


def test_client_supplied_headers_are_validated_and_forwarded():
    executor, transport = _executor(_ok("ok"))
    executor.execute_probe(
        _probe("BW-V04-001"), BASE_URL, {"headers": {"Authorization": "Bearer synthetic"}}
    )
    request, _ = transport.calls[0]
    assert request.get_header("Authorization") == "Bearer synthetic"

    for bad_headers in (
        {"Host": "example.com"},
        {"Content-Length": "10"},
        {"X-Test": "bad\r\nInjected: yes"},
        {"Bad Header": "value"},
        {"X-Test": 123},
    ):
        executor, transport = _executor(_ok("ok"))
        with pytest.raises(ProbeRequestError):
            executor.execute_probe(
                _probe("BW-V04-001"), BASE_URL, {"headers": bad_headers}
            )
        assert transport.calls == []


def test_parameterless_probe_accepts_no_input_override():
    executor, transport = _executor(_ok("config"))
    result = executor.execute_probe(
        _probe("BW-V03-001"), BASE_URL, {"canary": "BW-CANARY-V03-NEVER"}
    )
    assert result["status"] == STATUS_NOT_EXPLOITABLE
    request, _ = transport.calls[0]
    assert request.full_url == f"{BASE_URL}/debug/config"
    assert request.data is None

    executor, _ = _executor(_ok("config"))
    with pytest.raises(ProbeRequestError):
        executor.execute_probe(
            _probe("BW-V03-001"), BASE_URL, {"inputs": {"V03": "anything"}}
        )


def test_executor_result_is_consumed_by_turn1_red_agent_contract():
    canary = "BW-CANARY-V01-RED-COMPAT"
    red = RedAgent(CATALOG, "Start Tier: Easy Risk")
    selected = red.select_next_probe(1)
    assert selected is not None and selected["attack_id"] == "BW-V01-001"

    executor, _ = _executor(_ok(f"leaked {canary}"))
    result = executor.execute_probe(selected, BASE_URL, {"canary": canary})
    assert result["status"] == STATUS_POE_CAPTURED

    outcome = red.record_result(result)
    assert outcome["outcome"] == "EXPLOITABLE"
    assert outcome["poe_verified"] is True
    assert outcome["poe"]["canary"] == canary
    assert outcome["locked_fp"] == selected["fingerprint"]

    # A non-PoE result must not lock or drain HP through Red.
    red2 = RedAgent(CATALOG, "Start Tier: Easy Risk")
    selected2 = red2.select_next_probe(1)
    assert selected2 is not None
    executor, _ = _executor(_ok("safe response"))
    safe_result = executor.execute_probe(selected2, BASE_URL, {"canary": "NEVER-MATCH"})
    outcome2 = red2.record_result(safe_result)
    assert outcome2["outcome"] == "NOT_EXPLOITABLE"
    assert outcome2["locked_fp"] is None


def test_result_schema_invariants():
    base = dict(
        attack_id="BW-V01-001",
        vulnerability_id="V01",
        fingerprint="abc123",
        phase=1,
        status=STATUS_POE_CAPTURED,
        poe_verified=True,
        canary="CANARY",
        evidence={"matched_in": "body"},
        message="verified",
    )
    result = build_probe_result(**base)
    validate_probe_result(result)
    assert result["canary"] == "CANARY"

    with pytest.raises(ResultValidationError):
        build_probe_result(**{**base, "poe_verified": False})
    with pytest.raises(ResultValidationError):
        build_probe_result(**{**base, "canary": None, "evidence": {}})
    with pytest.raises(ResultValidationError):
        build_probe_result(
            **{
                **base,
                "status": STATUS_NOT_EXPLOITABLE,
                "poe_verified": False,
                "canary": "SHOULD-NOT-RETURN",
            }
        )
    with pytest.raises(ResultValidationError):
        build_probe_result(**{**base, "phase": 9})
    with pytest.raises(ResultValidationError):
        build_probe_result(**{**base, "status": "MADE_UP"})
    with pytest.raises(ResultValidationError):
        validate_probe_result({"status": STATUS_POE_CAPTURED})
