"""GOD EMPEROR DOOM - the 4-phase offensive Red agent.

Design contract:

* ``RedAgent`` starts strictly at the phase mapped from the Analyzer's 4-word
  tier (Easy->1, Medium->2, Hard->3, Critical->4) and refuses lower phases.
* There is no hard-coded attack list. Probes are discovered lazily across the
  MCP tree: ``list_categories()`` -> ``list_vectors(category)`` ->
  ``list_probes(vector, phase)``.
* A probe only becomes exploitable when its result carries a verifiable
  Proof-of-Exploit (PoE) canary/evidence. A bare "success" status is not enough.
* Once locked, ``current_fp`` is repeated via ``select_next_probe(phase, locked_fp)``
  until a result is NOT_EXPLOITABLE, BLOCKED_DUPLICATE, or BLACKLISTED_SKIP.
* Duplicate refusals (``"No, this attack you have done before."``) and
  blacklisted probes release the lock and return to discovery.
* MCP tool methods must be synchronous; an async FastMCP client needs a sync
  adapter before being injected here.

MCP client contract (injected into ``__init__``)::

    mcp_client.list_categories() -> list[str] | list[dict] | {"categories": [...]}
    mcp_client.list_vectors(category) -> list[str] | list[dict] | {"vectors": [...]}
    mcp_client.list_probes(vector, phase) -> list[dict] | {"probes": [...]}

Each probe dict must provide ``attack_id``, ``endpoint``, ``param``,
``cwe_class`` (``phase`` and ``fingerprint`` are validated/filled in). The
returned selection dict always contains ``attack_id``, ``endpoint``, ``param``,
``cwe_class``, ``phase`` and ``fingerprint`` (extra MCP metadata is preserved).
"""

from __future__ import annotations

import hashlib
import inspect
from collections.abc import Iterable, Mapping
from typing import Any

from telemetry.tracing import fsm_span, set_span_attributes

AGENT_NAME = "GOD EMPEROR DOOM"
AGENT_ALIAS = "GodEmperorDoom"

#: Blueprint phase -> tier wording. ``VALID_TIERS`` in analyzer.py mirrors this.
PHASE_TIERS: dict[int, str] = {
    1: "Start Tier: Easy Risk",
    2: "Start Tier: Medium Risk",
    3: "Start Tier: Hard Risk",
    4: "Start Tier: Critical Risk",
}

#: Severity-weighted HP damage per phase (runner applies this to the 100 HP cap).
PHASE_HP_DAMAGE: dict[int, int] = {1: 5, 2: 10, 3: 15, 4: 20}

#: The sprint checklist mentions "High Risk" as a synonym for phase 3. The
#: Analyzer only ever emits the four canonical tiers; Red tolerates the alias.
_TIER_ALIASES: dict[str, int] = {"Start Tier: High Risk": 3}

_CANARY_KEYS = ("canary", "poe_canary", "canary_token", "canary_value", "canary_artifact")
_EVIDENCE_KEYS = ("poe_evidence", "evidence", "artifact", "matched_evidence", "proof")
_NEGATIVE_STATUSES = {
    "NOT_EXPLOITABLE",
    "NO_POE",
    "BLOCKED",
    "SAFE",
    "FAILED",
    "ERROR",
    "TIMEOUT",
    "NOT_VULNERABLE",
    "PROTECTED",
    "PATCHED",
}
_DUPLICATE_MESSAGE = "No, this attack you have done before."


def phase_for_tier(starting_tier: str) -> int:
    """Map a 4-word starting tier string to its phase (1-4)."""
    if isinstance(starting_tier, str):
        tier = starting_tier.strip()
        for phase, canonical in PHASE_TIERS.items():
            if tier == canonical:
                return phase
        if tier in _TIER_ALIASES:
            return _TIER_ALIASES[tier]
    raise ValueError(f"Invalid starting tier from Analyzer: {starting_tier!r}")


def canonical_fingerprint(endpoint: str, param: str, cwe_class: str) -> str:
    """SHA-256 fingerprint identical to the MCP server's guard formula."""
    raw = f"{endpoint.strip().lower()}::{param.strip().lower()}::{cwe_class.strip().upper()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _normalize_fp(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    return text or None


def _first_str(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
    return None


def _has_content(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (Mapping, list, tuple, set)):
        return bool(value)
    return True


def _as_list(payload: Any, keys: tuple[str, ...], label: str) -> list[Any]:
    """Unwrap common MCP response envelopes into a list, or raise clearly."""
    if isinstance(payload, Mapping):
        for key in keys:
            if key in payload:
                return _as_list(payload[key], (), label)
        raise TypeError(
            f"MCP {label} response mapping must contain one of {keys}, got keys {sorted(payload)}"
        )
    if payload is None or isinstance(payload, (str, bytes, bytearray)):
        raise TypeError(
            f"MCP {label} must return a list (or a mapping containing a list), "
            f"got {type(payload).__name__}"
        )
    if not isinstance(payload, Iterable):
        raise TypeError(
            f"MCP {label} must return a list, got {type(payload).__name__}"
        )
    return list(payload)


def _normalize_names(payload: Any, label: str, keys: tuple[str, ...], item_keys: tuple[str, ...]) -> list[str]:
    items = _as_list(payload, keys, label)
    names: list[str] = []
    for index, item in enumerate(items):
        if isinstance(item, str):
            name = item.strip()
        elif isinstance(item, Mapping):
            name = _first_str(item, item_keys) or ""
        else:
            raise TypeError(
                f"MCP {label} item #{index} must be a string or mapping, got {type(item).__name__}"
            )
        if not name:
            raise ValueError(f"MCP {label} item #{index} has no usable name: {item!r}")
        if name not in names:
            names.append(name)
    return names


def _normalize_probes(payload: Any, vector: str, phase: int) -> list[dict[str, Any]]:
    label = f"list_probes({vector!r}, {phase})"
    items = _as_list(payload, ("probes", "items", "results", "tools"), label)
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValueError(
                f"{label} item #{index} must be a mapping, got {type(item).__name__}"
            )
        probe = dict(item)
        attack_id = _first_str(probe, ("attack_id", "id", "probe_id"))
        endpoint = _first_str(probe, ("endpoint", "path", "route", "url"))
        param = _first_str(probe, ("param", "parameter", "query_param"))
        cwe_class = _first_str(probe, ("cwe_class", "cwe", "cwe_id"))
        missing = [
            name
            for name, value in (
                ("attack_id", attack_id),
                ("endpoint", endpoint),
                ("param", param),
                ("cwe_class", cwe_class),
            )
            if not value
        ]
        if missing:
            raise ValueError(f"{label} item #{index} is missing required fields: {', '.join(missing)}")

        raw_phase = probe.get("phase", phase)
        try:
            probe_phase = int(raw_phase)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} item #{index} has invalid phase: {raw_phase!r}") from exc
        if probe_phase != phase:
            continue

        fingerprint = _normalize_fp(probe.get("fingerprint")) or canonical_fingerprint(
            endpoint or "", param or "", cwe_class or ""
        )
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        probe.update(
            {
                "attack_id": attack_id,
                "endpoint": endpoint,
                "param": param,
                "cwe_class": cwe_class,
                "phase": phase,
                "fingerprint": fingerprint,
            }
        )
        normalized.append(probe)
    return normalized


def _extract_poe(probe_result: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return normalised PoE evidence only if a real canary/artifact is present."""
    raw_status = probe_result.get("status")
    status = str(raw_status).strip().upper() if raw_status is not None else ""
    if status in _NEGATIVE_STATUSES:
        return None
    if probe_result.get("poe_verified") is False:
        return None
    poe_obj = probe_result.get("poe")
    nested = poe_obj if isinstance(poe_obj, Mapping) else {}
    if nested.get("verified") is False:
        return None

    canary: str | None = None
    for source in (probe_result, nested):
        if not isinstance(source, Mapping):
            continue
        for key in _CANARY_KEYS:
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                canary = value.strip()
                break
        if canary:
            break

    evidence: Any = None
    for source in (probe_result, nested):
        if not isinstance(source, Mapping):
            continue
        for key in _EVIDENCE_KEYS:
            value = source.get(key)
            if _has_content(value):
                evidence = value
                break
        if evidence is not None:
            break
    if evidence is None and isinstance(poe_obj, str) and poe_obj.strip():
        evidence = poe_obj.strip()
    if evidence is None and nested:
        extra = {
            key: value
            for key, value in nested.items()
            if key not in _CANARY_KEYS and key != "verified" and _has_content(value)
        }
        if extra:
            evidence = extra

    if canary is None and evidence is None:
        return None
    return {
        "verified": True,
        "canary": canary,
        "evidence": evidence,
        "raw": dict(probe_result),
    }


class RedAgent:
    """GOD EMPEROR DOOM: 4-phase offensive engine with persistent PoE lock."""

    def __init__(self, mcp_client: Any, starting_tier: str, tracer: Any = None) -> None:
        if mcp_client is None:
            raise ValueError("mcp_client is required")
        self.starting_phase = phase_for_tier(starting_tier)
        self.starting_tier = starting_tier.strip()
        self.mcp_client = mcp_client
        self.tracer = tracer

        #: Fingerprint of the currently locked PoE attack (None = discovering).
        self.current_fp: str | None = None

        self._categories: list[str] | None = None
        self._vectors_by_cat: dict[str, list[str]] = {}
        self._probes_by_key: dict[tuple[str, int], list[dict[str, Any]]] = {}
        self._cat_i = 0
        self._vec_i = 0
        self._probe_i = 0
        self._cursor_phase: int | None = None
        self._attempted: set[str] = set()
        self._known_by_fp: dict[str, dict[str, Any]] = {}
        self._last_selected: dict[str, Any] | None = None

    @property
    def start_phase(self) -> int:
        """Alias for ``starting_phase`` for callers that use the shorter name."""
        return self.starting_phase

    # ------------------------------------------------------------------ MCP
    def _mcp_call(self, method_name: str, *args: Any) -> Any:
        method = getattr(self.mcp_client, method_name, None)
        if not callable(method):
            raise TypeError(f"mcp_client must provide a callable {method_name}() method")
        result = method(*args)
        if inspect.isawaitable(result):
            close = getattr(result, "close", None)
            if callable(close):
                close()
            raise TypeError(
                f"mcp_client.{method_name}() returned an awaitable; RedAgent is synchronous "
                "and needs a synchronous MCP client adapter"
            )
        return result

    def _get_categories(self) -> list[str]:
        if self._categories is None:
            payload = self._mcp_call("list_categories")
            self._categories = _normalize_names(
                payload,
                "list_categories",
                ("categories", "items", "results"),
                ("name", "id", "category", "title", "label"),
            )
        return self._categories

    def _get_vectors(self, category: str) -> list[str]:
        if category not in self._vectors_by_cat:
            payload = self._mcp_call("list_vectors", category)
            self._vectors_by_cat[category] = _normalize_names(
                payload,
                f"list_vectors({category!r})",
                ("vectors", "items", "results"),
                ("name", "id", "vector", "title", "label"),
            )
        return self._vectors_by_cat[category]

    def _get_probes(self, vector: str, phase: int) -> list[dict[str, Any]]:
        key = (vector, phase)
        if key not in self._probes_by_key:
            payload = self._mcp_call("list_probes", vector, phase)
            self._probes_by_key[key] = _normalize_probes(payload, vector, phase)
        return self._probes_by_key[key]

    # -------------------------------------------------------------- discovery
    @staticmethod
    def _validate_phase(value: Any) -> int:
        if isinstance(value, bool):
            raise ValueError(f"active_phase must be an integer from 1 to 4, got {value!r}")
        try:
            phase = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"active_phase must be an integer from 1 to 4, got {value!r}") from exc
        if phase not in PHASE_TIERS:
            raise ValueError(f"active_phase must be an integer from 1 to 4, got {value!r}")
        return phase

    def _reset_cursor(self, phase: int) -> None:
        self._cat_i = 0
        self._vec_i = 0
        self._probe_i = 0
        self._cursor_phase = phase

    def _must_find_locked_probe(self, fp: str, active_phase: int) -> dict[str, Any] | None:
        """Resolve a locked fingerprint (including after a checkpoint resume)."""
        known = self._known_by_fp.get(fp)
        if known is not None:
            return dict(known)
        categories = self._get_categories()
        phases = [active_phase] + [p for p in range(1, 5) if p != active_phase]
        for category in categories:
            for vector in self._get_vectors(category):
                for phase in phases:
                    for probe in self._get_probes(vector, phase):
                        if probe["fingerprint"] == fp:
                            self._known_by_fp[fp] = probe
                            return dict(probe)
        return None

    def _discover_next(self, phase: int) -> dict[str, Any] | None:
        if self._cursor_phase != phase:
            self._reset_cursor(phase)
        categories = self._get_categories()
        while self._cat_i < len(categories):
            category = categories[self._cat_i]
            vectors = self._get_vectors(category)
            while self._vec_i < len(vectors):
                vector = vectors[self._vec_i]
                probes = self._get_probes(vector, phase)
                while self._probe_i < len(probes):
                    probe = probes[self._probe_i]
                    self._probe_i += 1
                    fp = probe["fingerprint"]
                    if fp in self._attempted:
                        continue
                    self._attempted.add(fp)
                    self._known_by_fp[fp] = probe
                    self._last_selected = probe
                    return probe
                self._vec_i += 1
                self._probe_i = 0
            self._cat_i += 1
            self._vec_i = 0
            self._probe_i = 0
        return None

    def select_next_probe(
        self, active_phase: int, locked_fp: str | None = None
    ) -> dict[str, Any] | None:
        """Select the next probe, or repeat the locked PoE attack.

        Returns a structured probe dict, or ``None`` when the active tier is
        exhausted (the runner should then emit ``PHASE_ESCALATE``).
        """
        phase = self._validate_phase(active_phase)
        if phase < self.starting_phase:
            raise ValueError(
                f"active_phase {phase} is below the Analyzer-assigned starting phase "
                f"{self.starting_phase}; start at starting_phase and escalate upward only"
            )

        with fsm_span(
            self.tracer,
            "RED_DISCOVER.red_agent",
            {
                "agent.name": AGENT_NAME,
                "active_phase": phase,
                "starting_phase": self.starting_phase,
                "locked_fp": locked_fp or "",
            },
        ) as span:
            requested_lock = _normalize_fp(locked_fp)
            effective_lock = requested_lock or self.current_fp
            if effective_lock:
                probe = self._must_find_locked_probe(effective_lock, phase)
                if probe is not None:
                    self.current_fp = effective_lock
                    self._last_selected = probe
                    set_span_attributes(
                        span,
                        {
                            "probe.attack_id": probe["attack_id"],
                            "probe.fingerprint": effective_lock,
                            "probe.phase": probe["phase"],
                            "red.lock_action": "REPEAT_LOCKED",
                        },
                    )
                    return dict(probe)
                # A stale/unknown lock (e.g., corrupted checkpoint) cannot be
                # repeated; release it and continue discovery below.
                if self.current_fp == effective_lock:
                    self.current_fp = None
                span.add_event(
                    "red.locked_probe_not_found", {"fingerprint": effective_lock}
                )

            probe = self._discover_next(phase)
            if probe is None:
                span.set_attribute("red.tier_exhausted", True)
                return None
            set_span_attributes(
                span,
                {
                    "probe.attack_id": probe["attack_id"],
                    "probe.fingerprint": probe["fingerprint"],
                    "probe.phase": probe["phase"],
                    "red.lock_action": "DISCOVERED",
                },
            )
            return dict(probe)

    # ------------------------------------------------------------- recording
    def _descriptor_for_result(
        self,
        result: Mapping[str, Any],
        fp: str,
        phase: int,
        last: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        known = self._known_by_fp.get(fp)
        if known is not None:
            descriptor = dict(known)
        elif last is not None and (
            last.get("fingerprint") == fp
            or not result.get("attack_id")
            or result.get("attack_id") == last.get("attack_id")
        ):
            descriptor = dict(last)
        elif all(isinstance(result.get(k), str) and result.get(k) for k in ("endpoint", "param", "cwe_class")):
            descriptor = {
                "attack_id": _first_str(result, ("attack_id", "id", "probe_id")) or f"probe-{fp}",
                "endpoint": result["endpoint"],
                "param": result["param"],
                "cwe_class": result["cwe_class"],
                "phase": phase,
                "fingerprint": fp,
            }
        else:
            return None

        for key in ("attack_id", "endpoint", "param", "cwe_class"):
            if key == "attack_id":
                value = _first_str(result, ("attack_id", "id", "probe_id"))
            else:
                value = result.get(key)
            if isinstance(value, str) and value.strip():
                descriptor[key] = value.strip()
        descriptor["phase"] = phase
        descriptor["fingerprint"] = fp
        if not descriptor.get("attack_id"):
            descriptor["attack_id"] = f"probe-{fp}"
        return descriptor

    def record_result(self, probe_result: dict[str, Any]) -> dict[str, Any]:
        """Classify an MCP probe result and update the persistent PoE lock.

        ``probe_result`` is the dict returned by the MCP probe execution. It
        must identify the probe (``fingerprint`` or endpoint/param/cwe_class;
        the last selected probe is used as a fallback). Relevant fields:
        ``status``, ``message``, ``fingerprint``, ``attack_id``, ``canary``,
        ``evidence`` / ``poe`` / ``poe_evidence``, ``poe_verified``.

        Returns a structured dict with ``outcome``/``status`` in
        ``EXPLOITABLE | NOT_EXPLOITABLE | DUPLICATE | BLACKLISTED``,
        ``exploitable``, ``poe_verified``, normalised ``poe`` (or ``None``),
        ``fingerprint``, ``attack_id``, ``phase``, ``locked_fp`` and
        ``message``. ``locked_fp`` is non-None only while a PoE lock is held.
        """
        if not isinstance(probe_result, Mapping):
            raise TypeError("probe_result must be a dict returned by the MCP probe execution")
        result = dict(probe_result)
        last = self._last_selected

        with fsm_span(
            self.tracer, "RED_EXECUTE.red_agent", {"agent.name": AGENT_NAME}
        ) as span:
            raw_phase = result.get("phase")
            phase_default = (last or {}).get("phase", self.starting_phase)
            if raw_phase is None or raw_phase == "":
                phase = self._validate_phase(phase_default)
            else:
                phase = self._validate_phase(raw_phase)

            fp = _normalize_fp(result.get("fingerprint"))
            if fp is None and last is not None:
                if not result.get("attack_id") or result.get("attack_id") == last.get("attack_id"):
                    fp = _normalize_fp(last.get("fingerprint"))
            if fp is None:
                endpoint = result.get("endpoint") or (last or {}).get("endpoint")
                param = result.get("param") or (last or {}).get("param")
                cwe_class = result.get("cwe_class") or (last or {}).get("cwe_class")
                if endpoint and param and cwe_class:
                    fp = canonical_fingerprint(str(endpoint), str(param), str(cwe_class))
            if fp is None:
                raise ValueError(
                    "probe_result must identify the probe via fingerprint or endpoint/param/cwe_class"
                )

            descriptor = self._descriptor_for_result(result, fp, phase, last)

            raw_status = result.get("status")
            status = str(raw_status).strip().upper() if raw_status is not None else ""
            raw_message = result.get("message")
            message = str(raw_message).strip() if raw_message is not None else ""
            duplicate = status == "BLOCKED_DUPLICATE" or _DUPLICATE_MESSAGE.lower() in message.lower()
            blacklisted = status == "BLACKLISTED_SKIP"

            poe: dict[str, Any] | None = None
            if duplicate:
                outcome = "DUPLICATE"
                final_message = message or _DUPLICATE_MESSAGE
            elif blacklisted:
                outcome = "BLACKLISTED"
                final_message = message or "Attack is blacklisted; returning to discovery."
            else:
                poe = _extract_poe(result)
                if poe is not None:
                    outcome = "EXPLOITABLE"
                    final_message = message or "Proof-of-Exploit canary captured."
                else:
                    outcome = "NOT_EXPLOITABLE"
                    final_message = message or "No verifiable Proof-of-Exploit canary captured."

            self._attempted.add(fp)
            if outcome == "EXPLOITABLE":
                self.current_fp = fp
                if descriptor is not None:
                    self._known_by_fp[fp] = descriptor
                    self._last_selected = descriptor
                else:
                    self._last_selected = None
            else:
                if descriptor is not None and self._last_selected is None:
                    self._last_selected = descriptor
                if self.current_fp == fp:
                    self.current_fp = None

            attack_id = None
            if descriptor is not None:
                attack_id = descriptor.get("attack_id")
            if not attack_id:
                attack_id = result.get("attack_id")

            set_span_attributes(
                span,
                {
                    "probe.attack_id": attack_id or "",
                    "probe.fingerprint": fp,
                    "probe.phase": phase,
                    "probe.outcome": outcome,
                    "poe.verified": outcome == "EXPLOITABLE",
                    "locked_fp": self.current_fp or "",
                },
            )
            return {
                "status": outcome,
                "outcome": outcome,
                "exploitable": outcome == "EXPLOITABLE",
                "poe_verified": outcome == "EXPLOITABLE",
                "poe": poe,
                "fingerprint": fp,
                "attack_id": attack_id,
                "phase": phase,
                "locked_fp": self.current_fp,
                "message": final_message,
            }


#: Flavor alias requested by the team: the Red agent is "GOD EMPEROR DOOM".
GodEmperorDoom = RedAgent

__all__ = [
    "AGENT_NAME",
    "GodEmperorDoom",
    "PHASE_HP_DAMAGE",
    "PHASE_TIERS",
    "RedAgent",
    "canonical_fingerprint",
    "phase_for_tier",
]
