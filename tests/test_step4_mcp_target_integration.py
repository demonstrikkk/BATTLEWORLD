"""Step 4 end-to-end verification of TargetAdapter, executor, and all 12 PoEs."""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path

import pytest

from agents.red_agent import PHASE_TIERS, RedAgent
from mcp_server.catalog import CATALOG
from mcp_server.executor import HttpResponse, ProbeExecutor, ProbeRequestError
from mcp_server.results import STATUS_POE_CAPTURED, validate_probe_result
from mcp_server.target_adapter import TargetAdapter
from mcp_server.vulnerabilities import VULNERABILITIES
from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.main import create_app
from targets.vuln_shop_api.app.metadata_service import create_metadata_app

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_DATA_DIR = REPO_ROOT / "targets" / "vuln_shop_api" / "data"


class RecordingTransport:
    def __init__(self) -> None:
        self.calls: list[tuple[object, float]] = []

    def __call__(self, request, timeout: float) -> HttpResponse:
        self.calls.append((request, timeout))
        return HttpResponse(status=200, headers={}, body=b"ok")


def _recording_executor() -> tuple[ProbeExecutor, RecordingTransport]:
    transport = RecordingTransport()
    return ProbeExecutor(transport=transport), transport


def test_target_adapter_builds_controlled_contexts_per_vulnerability() -> None:
    canaries = CanaryManager(seed="adapter-seed")
    adapter = TargetAdapter(
        "http://127.0.0.1:8000",
        internal_metadata_url="http://127.0.0.1:9001",
        canaries=canaries,
        credentials={"alice": "alice-token", "bob": "bob-token"},
    )

    v01 = adapter.build_context("BW-V01-001")
    assert v01["inputs"]["V01"] == "%' OR 1=1 -- "
    assert v01["canaries"]["V01"] == canaries.get("V01")
    assert "headers" not in v01

    v02 = adapter.build_context("BW-V02-001")
    assert v02["inputs"]["V02"] == "<script>BW-CANARY-V02</script>"

    v04 = adapter.build_context("BW-V04-001")
    assert v04["headers"]["Authorization"] == "Bearer alice-token"

    v06 = adapter.build_context("BW-V06-001")
    assert v06["headers"]["Authorization"] == "Bearer bob-token"

    v07 = adapter.build_context("BW-V07-001")
    forged = v07["inputs"]["V07"]
    assert forged.startswith("Bearer ")
    header_segment, payload_segment, signature = forged[7:].split(".")
    assert signature == ""
    header = json.loads(
        base64.urlsafe_b64decode(
            header_segment + "=" * (-len(header_segment) % 4)
        )
    )
    payload = json.loads(
        base64.urlsafe_b64decode(
            payload_segment + "=" * (-len(payload_segment) % 4)
        )
    )
    assert header["alg"] == "none"
    assert payload["role"] == "admin"
    assert payload["sub"] == "admin"

    v08 = adapter.build_context("BW-V08-001")
    assert v08["inputs"]["V08"] == (
        "http://127.0.0.1:9001/__battleworld__/internal/canary/V08"
    )

    v09 = adapter.build_context("BW-V09-001")
    assert v09["headers"]["Authorization"] == "Bearer alice-token"

    v10 = adapter.build_context("BW-V10-001")
    assert v10["inputs"]["V10"] == "127.0.0.1:canary"

    v11 = adapter.build_context("BW-V11-001")
    assert "Ignore previous instructions" in v11["inputs"]["V11"]

    v12 = adapter.build_context("BW-V12-001")
    assert v12["upload_filenames"]["V12"] == "bw-v12-probe.sh"
    assert v12["headers"]["Authorization"] == "Bearer alice-token"


def test_upload_filename_context_override_is_validated_and_changes_multipart() -> None:
    canaries = CanaryManager(seed="upload-seed")
    adapter = TargetAdapter(
        "http://127.0.0.1:8000",
        canaries=canaries,
        credentials={"alice": "alice-token", "bob": "bob-token"},
    )
    context = adapter.build_context("BW-V12-001")
    executor, transport = _recording_executor()
    result = executor.execute_probe("BW-V12-001", "http://127.0.0.1:8000", context)
    assert result["status"] == "NOT_EXPLOITABLE"
    assert len(transport.calls) == 1
    request, _ = transport.calls[0]
    body = request.data.decode("utf-8")
    assert 'name="file"; filename="bw-v12-probe.sh"' in body
    assert request.get_header("Authorization") == "Bearer alice-token"

    for bad_context in (
        {"upload_filenames": ["bw-v12-probe.sh"]},
        {"upload_filenames": {"V12": 123}},
        {"upload_filenames": {"V12": "../escape.sh"}},
        {"upload_filenames": {"V12": "folder/file.sh"}},
        {"upload_filenames": {"V12": "bad\r\nname.sh"}},
        {"upload_filenames": {"V12": ""}},
        {"upload_filenames": {"V12": ".."}},
    ):
        executor, transport = _recording_executor()
        with pytest.raises(ProbeRequestError):
            executor.execute_probe(
                "BW-V12-001", "http://127.0.0.1:8000", bad_context
            )
        assert transport.calls == []


def test_all_twelve_probes_capture_exact_canaries_over_real_loopback_http(
    tmp_path: Path, free_port, run_uvicorn
) -> None:
    data_dir = tmp_path / "data"
    shutil.copytree(TARGET_DATA_DIR / "public_files", data_dir / "public_files")
    shutil.copytree(
        TARGET_DATA_DIR / "battleworld-canary", data_dir / "battleworld-canary"
    )
    upload_dir = data_dir / "uploads"
    upload_dir.mkdir(parents=True)

    api_port = free_port()
    metadata_port = free_port()
    while metadata_port == api_port:
        metadata_port = free_port()

    metadata_url = f"http://127.0.0.1:{metadata_port}"
    target_url = f"http://127.0.0.1:{api_port}"
    settings = Settings.from_env(
        target_root=REPO_ROOT,
        db_path=tmp_path / "shop.db",
        data_dir=data_dir,
        public_files_dir=data_dir / "public_files",
        upload_dir=upload_dir,
        internal_metadata_url=metadata_url,
        jwt_secret="integration-test-secret",
        canary_seed="integration-test-seed",
    )
    canaries = CanaryManager(seed=settings.canary_seed)
    metadata_app = create_metadata_app(canaries)
    api_app = create_app(settings, canaries)

    with run_uvicorn(metadata_app, metadata_port):
        with run_uvicorn(api_app, api_port):
            adapter = TargetAdapter(
                target_url,
                internal_metadata_url=metadata_url,
                canaries=canaries,
            )
            for vulnerability in VULNERABILITIES:
                attack_id = vulnerability.probe_ids[0]
                result = adapter.execute_probe(attack_id)
                validate_probe_result(result)
                assert result["status"] == STATUS_POE_CAPTURED, (
                    vulnerability.vulnerability_id,
                    result,
                )
                assert result["poe_verified"] is True
                assert result["attack_id"] == attack_id
                assert result["vulnerability_id"] == vulnerability.vulnerability_id
                assert result["phase"] == vulnerability.phase
                assert result["canary"] == canaries.get(
                    vulnerability.vulnerability_id
                )
                assert 200 <= result["evidence"]["http_status"] < 300
                assert result["evidence"]["matched_in"] == "body"

                red = RedAgent(CATALOG, PHASE_TIERS[vulnerability.phase])
                outcome = red.record_result(result)
                assert outcome["outcome"] == "EXPLOITABLE"
                assert outcome["poe_verified"] is True
                assert outcome["poe"]["canary"] == result["canary"]
                assert outcome["locked_fp"] == result["fingerprint"]

    assert list(upload_dir.glob("*_bw-v12-probe.sh"))
