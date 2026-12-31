"""Step 3 static validation of Docker packaging and target safety boundaries."""

from __future__ import annotations

import ast
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_APP_DIR = REPO_ROOT / "targets" / "vuln_shop_api" / "app"


def _load_compose() -> dict:
    compose_path = REPO_ROOT / "docker-compose.yml"
    return yaml.safe_load(compose_path.read_text(encoding="utf-8"))


def test_compose_defines_loopback_api_and_private_internal_metadata_service() -> None:
    compose = _load_compose()
    assert compose["name"] == "battleworld"
    services = compose["services"]
    assert set(services) == {"api", "bw-internal"}

    api = services["api"]
    assert api["ports"] == ["127.0.0.1:8000:8000"]
    assert api["depends_on"]["bw-internal"]["condition"] == "service_healthy"
    assert api["volumes"] == ["./targets/vuln_shop_api:/app/targets/vuln_shop_api"]
    assert api["build"]["context"] == "."
    assert api["build"]["dockerfile"] == "targets/vuln_shop_api/Dockerfile"
    assert api["image"] == "battleworld-vuln-shop-api:local"
    assert api["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in api["security_opt"]
    assert api.get("privileged", False) is False
    assert all("docker.sock" not in volume for volume in api.get("volumes", []))
    command = " ".join(str(part) for part in api["command"])
    assert "targets.vuln_shop_api.app.main:app" in command
    assert "--reload" in command
    assert "--reload-dir /app/targets/vuln_shop_api/app" in command
    assert "--host 0.0.0.0" in command
    assert "--port 8000" in command

    internal = services["bw-internal"]
    assert "ports" not in internal
    assert internal["expose"] == ["8001"]
    assert internal["read_only"] is True
    assert internal["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in internal["security_opt"]
    assert internal.get("privileged", False) is False
    assert "volumes" not in internal
    internal_command = " ".join(str(part) for part in internal["command"])
    assert "targets.vuln_shop_api.app.metadata_service:app" in internal_command
    assert "--port 8001" in internal_command

    assert api["environment"]["BATTLEWORLD_INTERNAL_METADATA_URL"] == "http://bw-internal:8001"
    assert (
        api["environment"]["BATTLEWORLD_CANARY_SEED"]
        == internal["environment"]["BATTLEWORLD_CANARY_SEED"]
    )
    assert (
        api["environment"]["BATTLEWORLD_CANARIES_JSON"]
        == internal["environment"]["BATTLEWORLD_CANARIES_JSON"]
    )
    assert api["environment"]["BATTLEWORLD_RESET_DB_ON_START"] == "${BATTLEWORLD_RESET_DB_ON_START:-0}"
    assert compose["networks"]["default"]["name"] == "battleworld-sandbox"


def test_dockerfile_uses_target_requirements_non_root_and_healthcheck() -> None:
    dockerfile = (REPO_ROOT / "targets" / "vuln_shop_api" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "FROM python:3.13-slim" in dockerfile
    assert "targets/vuln_shop_api/requirements.txt" in dockerfile
    assert "COPY mcp_server /app/mcp_server" in dockerfile
    assert "COPY targets /app/targets" in dockerfile
    assert "USER battleworld" in dockerfile
    assert "useradd" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "http://127.0.0.1:8000/health" in dockerfile
    assert "privileged" not in dockerfile.lower()

    requirements = {
        line.strip().split("==")[0].split("[")[0].lower()
        for line in (
            REPO_ROOT / "targets" / "vuln_shop_api" / "requirements.txt"
        ).read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    assert {"fastapi", "uvicorn", "python-multipart"} <= requirements


def test_dockerignore_and_gitignore_exclude_runtime_artifacts() -> None:
    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert ".git" in dockerignore
    assert ".env" in dockerignore
    assert ".env.*" in dockerignore
    assert "*.db" in dockerignore
    assert "targets/vuln_shop_api/data/uploads/*" in dockerignore

    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "*.db" in gitignore
    assert "targets/vuln_shop_api/data/uploads/*" in gitignore
    assert "!targets/vuln_shop_api/data/uploads/.gitkeep" in gitignore


def test_target_runtime_source_has_no_shell_or_process_execution_calls() -> None:
    unsafe_modules = {"subprocess"}
    unsafe_attr_calls = {
        ("os", "system"),
        ("os", "popen"),
        ("os", "spawnv"),
        ("os", "execl"),
    }
    unsafe_builtin_calls = {"eval", "exec", "compile", "__import__"}

    for path in sorted(TARGET_APP_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in unsafe_modules, path
            elif isinstance(node, ast.ImportFrom):
                module = (node.module or "").split(".")[0]
                assert module not in unsafe_modules, path
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in unsafe_builtin_calls, path
                elif isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name):
                        pair = (node.func.value.id, node.func.attr)
                        assert pair not in unsafe_attr_calls, path
                    for keyword in node.keywords:
                        if keyword.arg == "shell":
                            raise AssertionError(f"shell= keyword in {path}")
