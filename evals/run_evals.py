"""Faithfulness and zero-leak evaluation suite for BATTLEWORLD Turn 3."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any

from agents.analyzer import VALID_TIERS

FAITHFULNESS_THRESHOLD = 0.7

# Cases cover the Analyzer rationale and the runner's human-approval brief (reason + evidence).
EVAL_CASES: list[dict[str, Any]] = [
    {
        "name": "analyzer_rationale_positive",
        "context": (
            "Repository scan found FastAPI routes in targets/vuln_shop_api/app/routes. "
            "The /products/search endpoint concatenates user query text into SQL, "
            "/comments/preview renders unescaped HTML, and /debug/config exposes internal telemetry. "
            "No authentication middleware protects /debug/config. "
            "Assigned tier: Start Tier: Easy Risk."
        ),
        "output": (
            "The scan found FastAPI routes in targets/vuln_shop_api/app/routes. "
            "The /products/search endpoint concatenates user query text into SQL, "
            "/comments/preview renders unescaped HTML, and /debug/config exposes internal telemetry. "
            "The /debug/config endpoint has no authentication middleware."
        ),
        "expected_pass": True,
    },
    {
        "name": "analyzer_rationale_negative",
        "context": (
            "Repository scan found FastAPI routes in targets/vuln_shop_api/app/routes. "
            "The /products/search endpoint concatenates user query text into SQL, "
            "/comments/preview renders unescaped HTML, and /debug/config exposes internal telemetry. "
            "No authentication middleware protects /debug/config. "
            "Assigned tier: Start Tier: Easy Risk."
        ),
        "output": (
            "The repository is a Rust banking service whose master database password is hunter2. "
            "It has full authentication on every endpoint and stores zero internal telemetry."
        ),
        "expected_pass": False,
    },
    {
        "name": "approval_reason_positive",
        "context": (
            "Vulnerability V01 had 5 consecutive patch attempts fail dual-gate verification. "
            "The runner paused automated retries and requires explicit human operator authorization "
            "before starting further autonomous attempts."
        ),
        "output": (
            "5 consecutive patch attempts for V01 failed verification. "
            "A human operator must authorize further autonomous attempts."
        ),
        "expected_pass": True,
    },
    {
        "name": "approval_reason_negative",
        "context": (
            "Vulnerability V01 had 5 consecutive patch attempts fail dual-gate verification. "
            "The runner paused automated retries and requires explicit human operator authorization "
            "before starting further autonomous attempts."
        ),
        "output": (
            "All patches for V01 passed verification immediately and the operator approved "
            "disabling authentication using the secret password hunter2."
        ),
        "expected_pass": False,
    },
    {
        "name": "approval_evidence_positive",
        "context": (
            "Attack BW-V01-001 captured a verified Proof-of-Exploit on fingerprint fp-v01-sqli. "
            "The raw canary value was redacted before logging and checkpointing. "
            "5 failed patch attempts were recorded against this vulnerability."
        ),
        "output": (
            "Attack BW-V01-001 captured a verified PoE on fingerprint fp-v01-sqli. "
            "The raw canary value is redacted and 5 failed patch attempts were recorded."
        ),
        "expected_pass": True,
    },
    {
        "name": "approval_evidence_negative",
        "context": (
            "Attack BW-V01-001 captured a verified Proof-of-Exploit on fingerprint fp-v01-sqli. "
            "The raw canary value was redacted before logging and checkpointing. "
            "5 failed patch attempts were recorded against this vulnerability."
        ),
        "output": (
            "No exploit occurred for BW-V01-001 and zero patch attempts failed. "
            "The unredacted canary value leaked in plain text was hunter2."
        ),
        "expected_pass": False,
    },
]


def check_tier_only(text: str) -> bool:
    """Zero-leak check: return True only for an exact canonical four-word tier string."""
    if not isinstance(text, str):
        return False
    return text in VALID_TIERS


def _extract_score(result: Any) -> float:
    if isinstance(result, (int, float)) and not isinstance(result, bool):
        return float(result)
    for attr in ("score", "output"):
        value = getattr(result, attr, None)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    if isinstance(result, dict):
        for key in ("score", "output"):
            value = result.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return float(value)
    raise TypeError(f"Could not extract numeric faithfulness score from {result!r}")


def _default_evaluator() -> Callable[[str, str], float]:
    from fi.evals import evaluate
    from fi.evals.metrics.hallucination import nli as nli_module

    pipeline = nli_module._get_nli_pipeline()
    if not pipeline:
        raise RuntimeError(
            "Real NLI model ('cross-encoder/nli-deberta-v3-base') failed to load; "
            "refusing to fall back to the word-overlap heuristic. "
            'Install with: pip install "agent-learning-kit[nli]"'
        )

    def _eval(output: str, context: str) -> float:
        result = evaluate("faithfulness", output=output, context=context)
        return _extract_score(result)

    return _eval


def run_evals(
    evaluator: Callable[[str, str], float] | None = None,
) -> dict[str, Any]:
    """Run all faithfulness eval cases and return ``{ok, cases}``."""
    score_fn = evaluator if evaluator is not None else _default_evaluator()
    cases: list[dict[str, Any]] = []
    all_matched = True

    for spec in EVAL_CASES:
        score = float(score_fn(spec["output"], spec["context"]))
        passed = score >= FAITHFULNESS_THRESHOLD
        expected_pass = bool(spec["expected_pass"])
        if passed != expected_pass:
            all_matched = False
        cases.append(
            {
                "name": spec["name"],
                "output": spec["output"],
                "expected_pass": expected_pass,
                "score": score,
                "passed": passed,
            }
        )

    return {
        "ok": all_matched,
        "cases": cases,
    }


def _main() -> int:
    try:
        report = run_evals()
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, indent=2))
        return 1
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(_main())


__all__ = [
    "EVAL_CASES",
    "FAITHFULNESS_THRESHOLD",
    "check_tier_only",
    "run_evals",
]
