"""BATTLEWORLD Step 1: vulnerability matrix, MCP probe catalog, and safe executor foundation.

Public entry points are re-exported here for convenience; individual concerns
live in separate modules:

* ``vulnerabilities`` - authoritative, centralized vulnerability matrix
* ``catalog``         - RedAgent-compatible MCP probe catalog
* ``evidence``        - canary resolution and response matching
* ``results``         - standardized probe result schema/validation
* ``executor``        - restricted local HTTP probe execution
"""

from mcp_server.catalog import (
    CATALOG,
    InvalidPhaseError,
    ProbeValidationError,
    ProbeCatalog,
    UnknownCategoryError,
    UnknownProbeError,
    UnknownVectorError,
    canonical_fingerprint,
    list_categories,
    list_probes,
    list_vectors,
)
from mcp_server.executor import (
    DEFAULT_EXECUTOR,
    ProbeConnectionError,
    ProbeExecutionError,
    ProbeExecutor,
    ProbeRequestError,
    ProbeTimeoutError,
    UnsafeTargetError,
    execute_probe,
    validate_target_base_url,
)
from mcp_server.results import (
    ALLOWED_STATUSES,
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
from mcp_server.vulnerabilities import (
    PHASE_DIFFICULTIES,
    PHASE_HP_DAMAGE,
    PROBES,
    PROBES_BY_ATTACK_ID,
    VULNERABILITIES,
    VULNERABILITIES_BY_ID,
    ProbeSpec,
    VulnerabilityDefinition,
    get_probe_spec,
    get_vulnerability,
)

__all__ = [
    "ALLOWED_STATUSES",
    "CATALOG",
    "DEFAULT_EXECUTOR",
    "InvalidPhaseError",
    "PHASE_DIFFICULTIES",
    "PHASE_HP_DAMAGE",
    "PROBES",
    "PROBES_BY_ATTACK_ID",
    "ProbeCatalog",
    "ProbeConnectionError",
    "ProbeExecutionError",
    "ProbeExecutor",
    "ProbeRequestError",
    "ProbeSpec",
    "ProbeTimeoutError",
    "ProbeValidationError",
    "ResultValidationError",
    "STATUS_BLOCKED",
    "STATUS_ERROR",
    "STATUS_FAILED",
    "STATUS_INCONCLUSIVE",
    "STATUS_NOT_EXPLOITABLE",
    "STATUS_POE_CAPTURED",
    "STATUS_TIMEOUT",
    "UnknownCategoryError",
    "UnknownProbeError",
    "UnknownVectorError",
    "UnsafeTargetError",
    "VULNERABILITIES",
    "VULNERABILITIES_BY_ID",
    "VulnerabilityDefinition",
    "build_probe_result",
    "canonical_fingerprint",
    "execute_probe",
    "get_probe_spec",
    "get_vulnerability",
    "list_categories",
    "list_probes",
    "list_vectors",
    "validate_probe_result",
    "validate_target_base_url",
]
