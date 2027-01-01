"""Gate 2 functional regression verifier backed by the trusted host test suite."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from arena.verifier import GATE_FAILED, GATE_INCONCLUSIVE, GATE_PASSED, GateResult

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FUNCTIONAL_TEST_PATH = REPO_ROOT / "tests" / "test_functional.py"
DEFAULT_TIMEOUT_SECONDS = 60.0

_SAFE_ENV_KEYS = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMROOT",
    "WINDIR",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)


def _minimal_subprocess_env(workspace: Path) -> dict[str, str]:
    """Build a minimal environment for Gate 2 with no API keys or host secrets."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env["PYTHONPATH"] = str(workspace)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _summarize_output(stdout: str, stderr: str, *, limit: int = 400) -> str:
    combined = (stdout or "").strip()
    if stderr and stderr.strip():
        combined = f"{combined}\n{stderr.strip()}".strip() if combined else stderr.strip()
    if not combined:
        return "no output"
    if len(combined) <= limit:
        return combined
    return combined[-limit:]


class PytestFunctionalVerifier:
    """Runs the host repo's trusted ``tests/test_functional.py`` against a workspace.

    Security boundary note: this runs patched target code in a subprocess with a
    minimal environment (no API keys or credentials). It is not OS-level sandbox
    isolation, so only trusted projects should be verified.
    """

    def __init__(
        self,
        *,
        test_file: str | Path | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.test_file = (
            Path(test_file).expanduser().resolve()
            if test_file is not None
            else DEFAULT_FUNCTIONAL_TEST_PATH.resolve()
        )
        self.timeout_seconds = float(timeout_seconds)

    def verify(
        self,
        *,
        repo_path: Path,
        vulnerability_id: str,
        attack_id: str,
        patch_diff: str,
    ) -> GateResult:
        del attack_id, patch_diff
        try:
            workspace = Path(repo_path).expanduser().resolve()
        except OSError as exc:
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 2 could not resolve workspace path for {vulnerability_id}: {exc}",
            )
        if not workspace.is_dir():
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 2 workspace does not exist for {vulnerability_id}: {workspace}",
            )
        if not (workspace / "targets").is_dir():
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 2 workspace is missing the target package ('targets/') for {vulnerability_id}.",
            )
        if not self.test_file.is_file():
            return GateResult(
                GATE_INCONCLUSIVE,
                f"Gate 2 trusted functional suite not found: {self.test_file}",
            )

        with tempfile.TemporaryDirectory(prefix="battleworld-gate2-") as temp_dir:
            temp_path = Path(temp_dir)
            copied_test = temp_path / "test_functional.py"
            try:
                shutil.copy2(self.test_file, copied_test)
            except OSError as exc:
                return GateResult(
                    GATE_INCONCLUSIVE,
                    f"Gate 2 could not stage trusted test suite for {vulnerability_id}: {exc}",
                )

            cmd = [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "--no-header",
                "-p",
                "no:cacheprovider",
                "-o",
                "addopts=",
                str(copied_test),
            ]
            env = _minimal_subprocess_env(workspace)
            try:
                completed = subprocess.run(
                    cmd,
                    cwd=str(temp_path),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout_seconds,
                    shell=False,
                )
            except subprocess.TimeoutExpired:
                return GateResult(
                    GATE_INCONCLUSIVE,
                    (
                        f"Gate 2 timed out after {self.timeout_seconds:g}s "
                        f"verifying {vulnerability_id}."
                    ),
                )
            except (OSError, subprocess.SubprocessError) as exc:
                return GateResult(
                    GATE_INCONCLUSIVE,
                    f"Gate 2 failed to execute for {vulnerability_id}: {type(exc).__name__}: {exc}",
                )

        summary = _summarize_output(completed.stdout, completed.stderr)
        if completed.returncode == 0:
            return GateResult(
                GATE_PASSED,
                f"Gate 2 passed for {vulnerability_id}: trusted functional suite exited 0 ({summary}).",
            )
        if completed.returncode == 1:
            return GateResult(
                GATE_FAILED,
                f"Gate 2 failed for {vulnerability_id}: trusted functional suite exited 1 ({summary}).",
            )
        return GateResult(
            GATE_INCONCLUSIVE,
            (
                f"Gate 2 inconclusive for {vulnerability_id}: pytest exited "
                f"{completed.returncode} ({summary})."
            ),
        )


__all__ = [
    "DEFAULT_FUNCTIONAL_TEST_PATH",
    "DEFAULT_TIMEOUT_SECONDS",
    "PytestFunctionalVerifier",
]
