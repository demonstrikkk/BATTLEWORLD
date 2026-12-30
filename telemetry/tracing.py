"""Future AGI TraceAI setup for the Red vs. Blue Security Arena.

Public helpers used by every agent and by ``agents/runner.py``:

* ``init_tracing(service_name="red-blue-arena")`` -> ``(tracer, provider)``
* ``shutdown_tracing(provider)`` -> flushes spans and calls ``provider.shutdown()``
* ``log_analyzer_rationale(span, payload)`` -> attaches the Analyzer's full
  structured reasoning to the Audit Channel (TraceAI) only
* ``fsm_span(tracer, name, attributes)`` -> context manager for FSM state spans
* ``set_span_attributes(span, attributes)`` -> safe primitive/JSON attribute setter

When ``FI_API_KEY`` and ``FI_SECRET_KEY`` are configured, spans are exported to
Future AGI via ``fi-instrumentation-otel`` (``ProjectType.OBSERVE``). Without
credentials the module still returns a working OpenTelemetry ``TracerProvider``
so local development and tests never fail or leak half-configured exports.

Run ``python -m telemetry.tracing`` for a smoke test.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from opentelemetry import trace
from opentelemetry.trace import Span, Tracer

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SERVICE_NAME = "red-blue-arena"

#: Attributes every FSM state span should carry (see blueprint section 5).
FSM_SPAN_ATTRIBUTES = (
    "global_hp",
    "strike_count",
    "fingerprint",
    "gate_poe_pass",
    "gate_regression_pass",
)

#: Span attributes written by ``log_analyzer_rationale``.
ANALYZER_RATIONALE_JSON_ATTR = "analyzer.rationale_json"
ANALYZER_RATIONALE_EVENT = "analyzer.rationale"

_ACTIVE: dict[tuple[str, bool], tuple[Tracer, Any]] = {}
_OPENAI_INSTRUMENTED = False
_LOCK = threading.Lock()


def _load_env() -> None:
    """Load ``.env`` from the repository root without overriding real env vars."""
    load_dotenv(PROJECT_ROOT / ".env", override=False)


def _has_fi_credentials() -> bool:
    api_key = (os.getenv("FI_API_KEY") or "").strip()
    secret_key = (os.getenv("FI_SECRET_KEY") or "").strip()
    if bool(api_key) != bool(secret_key):
        logger.warning(
            "Only one of FI_API_KEY / FI_SECRET_KEY is set; TraceAI runs in local "
            "(non-exporting) mode until both are configured."
        )
    return bool(api_key and secret_key)


def _fast_json(value: Any) -> str:
    return json.dumps(value, default=str, sort_keys=True, ensure_ascii=False)


def _clean_attr_name(key: Any) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(key))


def _attribute_value(value: Any) -> Any | None:
    """Return a value OpenTelemetry accepts as an attribute; JSON for the rest."""
    if value is None:
        return None
    if isinstance(value, (bool, str, int, float)):
        return value
    if isinstance(value, (list, tuple)) and all(
        isinstance(item, (bool, str, int, float)) for item in value
    ):
        return list(value)
    return _fast_json(value)


def set_span_attributes(span: Span | None, attributes: Mapping[str, Any] | None) -> None:
    """Set span attributes, converting nested values to JSON strings.

    Never raises for ``None`` or non-recording spans so callers can use it
    freely inside both traced and untraced code paths.
    """
    if span is None or not attributes:
        return
    for key, value in attributes.items():
        converted = _attribute_value(value)
        if converted is None:
            continue
        span.set_attribute(_clean_attr_name(key), converted)


def log_analyzer_rationale(span: Span | None, payload: Mapping[str, Any]) -> None:
    """Write the Analyzer's complete structured rationale to the Audit Channel.

    The full payload is attached as ``analyzer.rationale_json`` and an
    ``analyzer.rationale`` span event, and each top-level field is also exposed
    as ``analyzer.<field>`` for quick filtering in the TraceAI dashboard.
    This data is Audit-Channel-only and is never returned to the Red agent.
    """
    if span is None or not isinstance(payload, Mapping):
        return
    serialized = _fast_json(dict(payload))
    span.set_attribute(ANALYZER_RATIONALE_JSON_ATTR, serialized)
    for key, value in payload.items():
        converted = _attribute_value(value)
        if converted is None:
            continue
        span.set_attribute(f"analyzer.{_clean_attr_name(key)}", converted)
    span.add_event(ANALYZER_RATIONALE_EVENT, {ANALYZER_RATIONALE_JSON_ATTR: serialized})


def _instrument_openai(provider: Any) -> None:
    """Instrument the OpenAI SDK once, routing spans to ``provider``."""
    global _OPENAI_INSTRUMENTED
    from traceai_openai import OpenAIInstrumentor

    instrumentor = OpenAIInstrumentor()
    if getattr(instrumentor, "is_instrumented_by_opentelemetry", False):
        return
    instrumentor.instrument(tracer_provider=provider)
    _OPENAI_INSTRUMENTED = True


def _uninstrument_openai() -> None:
    global _OPENAI_INSTRUMENTED
    try:
        from traceai_openai import OpenAIInstrumentor

        instrumentor = OpenAIInstrumentor()
        if getattr(instrumentor, "is_instrumented_by_opentelemetry", False):
            instrumentor.uninstrument()
    except Exception:  # pragma: no cover - best-effort cleanup
        logger.debug("Could not uninstrument traceai-openai", exc_info=True)
    finally:
        _OPENAI_INSTRUMENTED = False


def init_tracing(service_name: str = "red-blue-arena") -> tuple[Tracer, Any]:
    """Initialise TraceAI + OpenAI instrumentation and return ``(tracer, provider)``.

    Repeated calls with the same ``service_name`` return the existing active
    ``(tracer, provider)`` pair instead of creating duplicate exporters.
    """
    _load_env()
    remote = _has_fi_credentials()
    cache_key = (service_name, remote)
    with _LOCK:
        existing = _ACTIVE.get(cache_key)
        if existing is not None:
            return existing

    if remote:
        # Future AGI TraceAI: exports spans to the Future AGI observe project.
        from fi_instrumentation import register
        from fi_instrumentation.fi_types import ProjectType

        provider = register(
            project_type=ProjectType.OBSERVE,
            project_name=service_name,
            verbose=False,
        )
    else:
        # Local OpenTelemetry provider: API-compatible, exports nothing.
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider

        provider = TracerProvider(
            resource=Resource.create({"service.name": service_name})
        )

    _instrument_openai(provider)
    tracer = provider.get_tracer(service_name)
    with _LOCK:
        _ACTIVE[cache_key] = (tracer, provider)
    return tracer, provider


def shutdown_tracing(provider: Any) -> None:
    """Flush pending spans, then call ``provider.shutdown()``.

    Safe to call from a ``finally`` block (including with ``None``). Cleanup
    errors are logged instead of masking the run's real outcome. Once the last
    provider is shut down, the OpenAI instrumentor is detached so a later
    ``init_tracing()`` in the same process starts cleanly.
    """
    if provider is None:
        return

    flush = getattr(provider, "force_flush", None)
    if callable(flush):
        try:
            flush()
        except Exception:
            logger.exception("TraceAI force_flush failed during shutdown")

    shutdown = getattr(provider, "shutdown", None)
    if callable(shutdown):
        try:
            shutdown()
        except Exception:
            logger.exception("TraceAI provider.shutdown() failed")

    with _LOCK:
        for key, (_, active_provider) in list(_ACTIVE.items()):
            if active_provider is provider:
                _ACTIVE.pop(key, None)
        should_uninstrument = not _ACTIVE and _OPENAI_INSTRUMENTED
    if should_uninstrument:
        _uninstrument_openai()


def _default_tracer(tracer: Tracer | None) -> Tracer:
    return tracer if tracer is not None else trace.get_tracer("red-blue-arena")


@contextmanager
def fsm_span(
    tracer: Tracer | None,
    name: str,
    attributes: Mapping[str, Any] | None = None,
) -> Iterator[Span]:
    """Context manager for a named FSM / agent span with safe attributes.

    ``fsm_span(tracer, "RED_EXECUTE", {"global_hp": 95, "fingerprint": fp})``
    """
    with _default_tracer(tracer).start_as_current_span(name) as span:
        set_span_attributes(span, attributes)
        yield span


def _smoke_test() -> int:
    """Send one real trace (or a local span when credentials are absent)."""
    _load_env()
    mode = "Future AGI remote" if _has_fi_credentials() else "local (no FI credentials)"
    tracer, provider = init_tracing()
    try:
        with fsm_span(
            tracer,
            "TURN1_TRACING_SMOKE",
            {
                "global_hp": 100,
                "strike_count": 0,
                "fingerprint": "smoke-test",
                "gate_poe_pass": True,
                "gate_regression_pass": True,
            },
        ) as span:
            log_analyzer_rationale(
                span,
                {
                    "tech_stack": ["python"],
                    "exposed_routes": ["/smoke"],
                    "auth_gaps": [],
                    "heuristic_confidence": 1.0,
                    "note": "Turn 1 tracing smoke test",
                },
            )
            span.set_attribute("smoke.test", True)
        print(f"TraceAI smoke span completed in {mode} mode; shutting down...")
    finally:
        shutdown_tracing(provider)
    print("TraceAI smoke test finished cleanly (provider.shutdown() called).")
    return 0


if __name__ == "__main__":
    raise SystemExit(_smoke_test())
