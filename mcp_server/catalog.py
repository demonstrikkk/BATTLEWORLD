"""RedAgent-compatible MCP probe catalog derived from the authoritative registry.

The catalog exposes the exact synchronous methods ``RedAgent`` expects:

* ``list_categories() -> list[str]``
* ``list_vectors(category) -> list[str]``
* ``list_probes(vector, phase) -> list[dict]``

Probe descriptors are deterministic Python dictionaries containing all fields
required by Turn 1 plus Step 1 execution metadata. The catalog never executes
probes; execution lives in :mod:`mcp_server.executor`.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Mapping
from typing import Any

from mcp_server.vulnerabilities import (
    PROBES,
    VULNERABILITIES,
    ProbeSpec,
    VulnerabilityDefinition,
    get_probe_spec,
)


class CatalogLookupError(ValueError):
    """Base error for invalid catalog lookups."""


class UnknownCategoryError(CatalogLookupError):
    """Raised when a category is not registered."""


class UnknownVectorError(CatalogLookupError):
    """Raised when a vector is not registered."""


class UnknownProbeError(CatalogLookupError):
    """Raised when an attack id is not registered."""


class ProbeValidationError(CatalogLookupError):
    """Raised when a probe descriptor does not match the registered catalog."""


class InvalidPhaseError(CatalogLookupError):
    """Raised when a phase is not an integer from 1 to 4."""


def canonical_fingerprint(endpoint: str, param: str, cwe_class: str) -> str:
    """Return the SHA-256 fingerprint identical to ``agents.red_agent``'s formula."""
    raw = (
        f"{endpoint.strip().lower()}::"
        f"{param.strip().lower()}::"
        f"{cwe_class.strip().upper()}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _build_descriptor(
    vulnerability: VulnerabilityDefinition, probe: ProbeSpec, vector: str
) -> dict[str, Any]:
    return {
        "attack_id": probe.attack_id,
        "vulnerability_id": vulnerability.vulnerability_id,
        "method": vulnerability.method,
        "endpoint": vulnerability.endpoint,
        "param": vulnerability.param,
        "phase": vulnerability.phase,
        "cwe_class": vulnerability.cwe,
        "fingerprint": canonical_fingerprint(
            vulnerability.endpoint, vulnerability.param, vulnerability.cwe
        ),
        "vector": vector,
        "category": vulnerability.category,
        "auth_required": vulnerability.auth_required,
        "auth_context": probe.auth_context,
        "evidence_identifier": vulnerability.evidence_identifier,
        "expected_evidence_type": probe.evidence_type,
        "timeout": probe.timeout,
        "safe_execution_restrictions": list(probe.safe_restrictions),
    }


class ProbeCatalog:
    """In-memory deterministic catalog implementing the RedAgent MCP surface."""

    def __init__(self) -> None:
        self._categories: list[str] = []
        self._vectors_by_category: dict[str, list[str]] = {}
        self._categories_by_vector: dict[str, str] = {}
        self._descriptors_by_vector_phase: dict[tuple[str, int], list[dict[str, Any]]] = {}
        self._descriptors_by_attack_id: dict[str, dict[str, Any]] = {}
        self._build()

    def _build(self) -> None:
        for vulnerability in VULNERABILITIES:
            category = vulnerability.category
            if category not in self._vectors_by_category:
                self._categories.append(category)
                self._vectors_by_category[category] = []

            vector = vulnerability.name
            if vector in self._categories_by_vector:
                raise ValueError(f"Duplicate vector name in registry: {vector}")
            self._categories_by_vector[vector] = category
            self._vectors_by_category[category].append(vector)

            for probe in vulnerability.probes:
                descriptor = _build_descriptor(vulnerability, probe, vector)
                if probe.attack_id in self._descriptors_by_attack_id:
                    raise ValueError(f"Duplicate attack_id in catalog: {probe.attack_id}")
                self._descriptors_by_attack_id[probe.attack_id] = descriptor
                key = (vector, vulnerability.phase)
                self._descriptors_by_vector_phase.setdefault(key, []).append(descriptor)

        # Ensure every registry probe was actually included.
        registered_ids = {probe.attack_id for _, probe in PROBES}
        if registered_ids != set(self._descriptors_by_attack_id):
            raise ValueError("Catalog descriptors do not match the vulnerability registry")

    def list_categories(self) -> list[str]:
        """Return registered category names in deterministic order."""
        return list(self._categories)

    def list_vectors(self, category: str) -> list[str]:
        """Return vector names for ``category``; raise UnknownCategoryError if unknown."""
        if not isinstance(category, str) or category not in self._vectors_by_category:
            raise UnknownCategoryError(f"Unknown category: {category!r}")
        return list(self._vectors_by_category[category])

    @staticmethod
    def _validated_phase(phase: Any) -> int:
        if isinstance(phase, bool) or not isinstance(phase, int) or phase not in (1, 2, 3, 4):
            raise InvalidPhaseError(f"Phase must be an integer from 1 to 4, got {phase!r}")
        return phase

    def list_probes(self, vector: str, phase: int) -> list[dict[str, Any]]:
        """Return probe descriptors for ``vector`` and ``phase``.

        A registered vector with no probes at the requested phase returns an
        empty list (this is normal during RedAgent's lazy traversal). Unknown
        vectors and invalid phases raise catalog lookup errors.
        """
        if not isinstance(vector, str) or vector not in self._categories_by_vector:
            raise UnknownVectorError(f"Unknown vector: {vector!r}")
        valid_phase = self._validated_phase(phase)
        descriptors = self._descriptors_by_vector_phase.get((vector, valid_phase), [])
        return copy.deepcopy(descriptors)

    def to_red_tree(self) -> dict[str, dict[str, dict[int, list[dict[str, Any]]]]]:
        """Return the catalog as the nested tree used by RedAgent tests/tools."""
        tree: dict[str, dict[str, dict[int, list[dict[str, Any]]]]] = {}
        for category in self._categories:
            tree[category] = {}
            for vector in self._vectors_by_category[category]:
                tree[category][vector] = {
                    phase: self.list_probes(vector, phase) for phase in (1, 2, 3, 4)
                }
        return tree

    def all_probes(self) -> list[dict[str, Any]]:
        """Return all probe descriptors in deterministic registry order."""
        return copy.deepcopy(
            [
                descriptor
                for vector in self._categories_by_vector
                for phase in (1, 2, 3, 4)
                for descriptor in self._descriptors_by_vector_phase.get((vector, phase), [])
            ]
        )

    def find_probe(self, attack_id: str) -> dict[str, Any] | None:
        """Return a copy of the registered probe descriptor, or None if unknown."""
        if not isinstance(attack_id, str):
            return None
        descriptor = self._descriptors_by_attack_id.get(attack_id)
        return copy.deepcopy(descriptor) if descriptor is not None else None

    def require_probe(self, attack_id: str) -> dict[str, Any]:
        """Return a copy of the registered descriptor or raise UnknownProbeError."""
        descriptor = self.find_probe(attack_id)
        if descriptor is None:
            raise UnknownProbeError(f"Unknown probe attack_id: {attack_id!r}")
        return descriptor

    def resolve_probe(self, probe: str | Mapping[str, Any]) -> dict[str, Any]:
        """Validate a caller-supplied probe against the registered catalog.

        ``probe`` may be an ``attack_id`` string or a descriptor mapping produced
        by this catalog (as returned by RedAgent). Any supplied descriptor field
        that disagrees with the registered descriptor is rejected. The returned
        value is always a fresh copy of the authoritative registered descriptor.
        """
        if isinstance(probe, str):
            return self.require_probe(probe)
        if not isinstance(probe, Mapping):
            raise ProbeValidationError(
                "probe must be a registered attack_id string or probe descriptor mapping"
            )

        attack_id = probe.get("attack_id")
        if not isinstance(attack_id, str) or not attack_id.strip():
            raise ProbeValidationError("probe mapping must contain a non-empty attack_id string")
        registered = self.require_probe(attack_id.strip())

        for field in (
            "vulnerability_id",
            "method",
            "endpoint",
            "param",
            "phase",
            "cwe_class",
            "fingerprint",
            "vector",
            "category",
        ):
            if field in probe and probe[field] != registered[field]:
                raise ProbeValidationError(
                    f"Probe {attack_id!r} field {field!r} does not match the registered catalog"
                )
        return registered


CATALOG = ProbeCatalog()


def list_categories() -> list[str]:
    """Module-level RedAgent-compatible catalog method."""
    return CATALOG.list_categories()


def list_vectors(category: str) -> list[str]:
    """Module-level RedAgent-compatible catalog method."""
    return CATALOG.list_vectors(category)


def list_probes(vector: str, phase: int) -> list[dict[str, Any]]:
    """Module-level RedAgent-compatible catalog method."""
    return CATALOG.list_probes(vector, phase)


def get_registered_probe(attack_id: str) -> dict[str, Any]:
    """Return a copy of the registered descriptor or raise UnknownProbeError."""
    return CATALOG.require_probe(attack_id)


def validate_registered_probe(probe: str | Mapping[str, Any]) -> dict[str, Any]:
    """Validate ``probe`` against the catalog and return the registered descriptor copy."""
    return CATALOG.resolve_probe(probe)


# Guard against accidental registry/catalog mismatch at import time.
def _assert_probe_lookup_consistency() -> None:
    for _, probe_spec in PROBES:
        vulnerability, registered_spec = get_probe_spec(probe_spec.attack_id)
        descriptor = CATALOG.find_probe(probe_spec.attack_id)
        if descriptor is None:
            raise ValueError(f"Registry probe missing from catalog: {probe_spec.attack_id}")
        if registered_spec.attack_id != probe_spec.attack_id:
            raise ValueError("Probe registry lookup mismatch")
        if descriptor["vulnerability_id"] != vulnerability.vulnerability_id:
            raise ValueError("Catalog probe vulnerability mismatch")


_assert_probe_lookup_consistency()


__all__ = [
    "CATALOG",
    "CatalogLookupError",
    "InvalidPhaseError",
    "ProbeCatalog",
    "ProbeValidationError",
    "UnknownCategoryError",
    "UnknownProbeError",
    "UnknownVectorError",
    "canonical_fingerprint",
    "get_registered_probe",
    "list_categories",
    "list_probes",
    "list_vectors",
    "validate_registered_probe",
]
