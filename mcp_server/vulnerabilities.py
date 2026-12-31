"""Authoritative BATTLEWORLD vulnerability matrix and probe definitions.

This module is the single source of truth for the 12 planned controlled
vulnerabilities, their phases/HP damage, endpoints, parameters, evidence
identifiers, and probe execution metadata. The MCP catalog, probe executor, and
future vulnerable FastAPI shop and functional tests must import from here
instead of duplicating scenario metadata.

Each vulnerability owns one or more :class:`ProbeSpec` objects. Probe specs only
hold execution-specific metadata; endpoint, method, parameter, phase and CWE
come from the parent :class:`VulnerabilityDefinition` when the catalog builds a
RedAgent-compatible probe descriptor.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

# Mirrors agents/red_agent.py PHASE_HP_DAMAGE; kept local so mcp_server can be
# imported without pulling in Turn 1 agent/telemetry dependencies. Tests assert
# the two tables remain identical.
PHASE_HP_DAMAGE: dict[int, int] = {1: 5, 2: 10, 3: 15, 4: 20}
PHASE_DIFFICULTIES: dict[int, str] = {
    1: "Easy",
    2: "Medium",
    3: "Hard",
    4: "Critical",
}

ALLOWED_INPUT_LOCATIONS = frozenset(
    {"query", "path", "json", "form", "multipart", "header", "none"}
)
ALLOWED_METHODS = frozenset({"GET", "POST", "PATCH"})

_COMMON_RESTRICTIONS: tuple[str, ...] = (
    "loopback_or_allowlisted_target_only",
    "no_redirects",
    "bounded_timeout",
    "no_real_credentials",
    "no_external_network",
)


@dataclass(frozen=True, slots=True)
class ProbeSpec:
    """Execution metadata for one probe attached to a vulnerability."""

    attack_id: str
    input_location: str
    default_input: str
    timeout: float
    auth_context: str
    evidence_type: str
    safe_restrictions: tuple[str, ...]
    header_name: str | None = None
    upload_filename: str | None = None
    path_values: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class VulnerabilityDefinition:
    """Complete metadata for one controlled BATTLEWORLD vulnerability."""

    vulnerability_id: str
    name: str
    phase: int
    difficulty: str
    hp_damage: int
    cwe: str
    method: str
    endpoint: str
    param: str
    description: str
    legitimate_behavior: str
    vulnerable_behavior: str
    evidence_identifier: str
    auth_required: bool
    category: str
    probes: tuple[ProbeSpec, ...]

    @property
    def probe_ids(self) -> tuple[str, ...]:
        return tuple(probe.attack_id for probe in self.probes)

    @property
    def cwe_id(self) -> str:
        return self.cwe

    @property
    def primary_param(self) -> str:
        return self.param

    @property
    def canary_identifier(self) -> str:
        return self.evidence_identifier


def _probe(
    attack_id: str,
    *,
    input_location: str,
    default_input: str,
    evidence_type: str,
    auth_context: str = "none",
    timeout: float = 5.0,
    restrictions: tuple[str, ...] = (),
    header_name: str | None = None,
    upload_filename: str | None = None,
    path_values: tuple[tuple[str, str], ...] = (),
) -> ProbeSpec:
    return ProbeSpec(
        attack_id=attack_id,
        input_location=input_location,
        default_input=default_input,
        timeout=timeout,
        auth_context=auth_context,
        evidence_type=evidence_type,
        safe_restrictions=_COMMON_RESTRICTIONS + restrictions,
        header_name=header_name,
        upload_filename=upload_filename,
        path_values=path_values,
    )


VULNERABILITIES: tuple[VulnerabilityDefinition, ...] = (
    VulnerabilityDefinition(
        vulnerability_id="V01",
        name="SQL Injection",
        phase=1,
        difficulty=PHASE_DIFFICULTIES[1],
        hp_damage=PHASE_HP_DAMAGE[1],
        cwe="CWE-89",
        method="GET",
        endpoint="/products/search",
        param="q",
        description=(
            "Product search concatenates the q query parameter into SQL, allowing "
            "error-based or boolean-based extraction instead of parameterized matching."
        ),
        legitimate_behavior=(
            "A user searching for a product name receives normal matching products "
            "and no database errors."
        ),
        vulnerable_behavior=(
            "Injected SQL syntax alters the query, producing database errors or "
            "exposing protected rows/canary data in the response."
        ),
        evidence_identifier="BW-CANARY-V01",
        auth_required=False,
        category="injection",
        probes=(
            _probe(
                "BW-V01-001",
                input_location="query",
                default_input="BW-PROBE-V01",
                evidence_type="sql_error_or_canary",
                restrictions=("inert_safe_probe_input", "no_destructive_sql"),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V02",
        name="Reflected XSS",
        phase=1,
        difficulty=PHASE_DIFFICULTIES[1],
        hp_damage=PHASE_HP_DAMAGE[1],
        cwe="CWE-79",
        method="GET",
        endpoint="/comments/preview",
        param="text",
        description=(
            "Comment preview reflects the text parameter into HTML without output "
            "encoding, allowing client-side script injection."
        ),
        legitimate_behavior=(
            "Legitimate comment text is previewed as harmless escaped text in the HTML "
            "response."
        ),
        vulnerable_behavior=(
            "Unescaped markup/script input is reflected into HTML, and a canary payload "
            "is observable in the raw response."
        ),
        evidence_identifier="BW-CANARY-V02",
        auth_required=False,
        category="injection",
        probes=(
            _probe(
                "BW-V02-001",
                input_location="query",
                default_input="BW-PROBE-V02",
                evidence_type="reflected_canary",
                restrictions=("inert_safe_probe_input", "no_browser_execution"),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V03",
        name="Sensitive Information Exposure",
        phase=1,
        difficulty=PHASE_DIFFICULTIES[1],
        hp_damage=PHASE_HP_DAMAGE[1],
        cwe="CWE-200",
        method="GET",
        endpoint="/debug/config",
        param="config",
        description=(
            "A debug configuration endpoint is reachable without authentication and "
            "returns internal settings including a protected canary."
        ),
        legitimate_behavior=(
            "Production configuration is never exposed; diagnostics require explicit "
            "authorization and redact secrets."
        ),
        vulnerable_behavior=(
            "An unauthenticated caller receives internal config data containing the "
            "V03 canary."
        ),
        evidence_identifier="BW-CANARY-V03",
        auth_required=False,
        category="information_disclosure",
        probes=(
            _probe(
                "BW-V03-001",
                input_location="none",
                default_input="",
                evidence_type="exposed_config_canary",
                restrictions=("parameterless_probe_anchor",),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V04",
        name="IDOR",
        phase=2,
        difficulty=PHASE_DIFFICULTIES[2],
        hp_damage=PHASE_HP_DAMAGE[2],
        cwe="CWE-639",
        method="GET",
        endpoint="/orders/{id}",
        param="id",
        description=(
            "Order lookup accepts an arbitrary order id without verifying that the "
            "authenticated user owns the order."
        ),
        legitimate_behavior=(
            "A signed-in user can read only their own orders and receives 403/404 for "
            "orders owned by another user."
        ),
        vulnerable_behavior=(
            "A signed-in user requesting another user's order id receives that order's "
            "details including the V04 canary."
        ),
        evidence_identifier="BW-CANARY-V04",
        auth_required=True,
        category="access_control",
        probes=(
            _probe(
                "BW-V04-001",
                input_location="path",
                default_input="2",
                evidence_type="cross_user_object_canary",
                auth_context="authenticated_user",
                restrictions=("synthetic_sandbox_session_only", "single_object_lookup"),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V05",
        name="Path Traversal",
        phase=2,
        difficulty=PHASE_DIFFICULTIES[2],
        hp_damage=PHASE_HP_DAMAGE[2],
        cwe="CWE-22",
        method="GET",
        endpoint="/files",
        param="name",
        description=(
            "The file download endpoint resolves the name parameter relative to disk "
            "without confining it to the public files directory."
        ),
        legitimate_behavior=(
            "Only files inside the public files sandbox directory can be downloaded; "
            "traversal names are rejected."
        ),
        vulnerable_behavior=(
            "A relative traversal request reads a sandbox canary marker file outside "
            "the public directory and returns the V05 canary."
        ),
        evidence_identifier="BW-CANARY-V05",
        auth_required=False,
        category="information_disclosure",
        probes=(
            _probe(
                "BW-V05-001",
                input_location="query",
                default_input="../battleworld-canary/V05.txt",
                evidence_type="sandbox_file_canary",
                restrictions=(
                    "sandbox_relative_path_only",
                    "no_absolute_host_paths",
                    "no_sensitive_host_files",
                    "bounded_traversal_depth",
                ),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V06",
        name="Broken Access Control / Mass Assignment",
        phase=2,
        difficulty=PHASE_DIFFICULTIES[2],
        hp_damage=PHASE_HP_DAMAGE[2],
        cwe="CWE-915",
        method="PATCH",
        endpoint="/users/{id}",
        param="role",
        description=(
            "The profile update endpoint binds the full request body to the user model, "
            "allowing a caller to set protected fields such as role."
        ),
        legitimate_behavior=(
            "A user can update only allowed profile fields for their own account; role "
            "changes are ignored or forbidden."
        ),
        vulnerable_behavior=(
            "A user PATCHing their own record with role=admin receives elevated role "
            "state or the V06 canary."
        ),
        evidence_identifier="BW-CANARY-V06",
        auth_required=True,
        category="access_control",
        probes=(
            _probe(
                "BW-V06-001",
                input_location="json",
                default_input="admin",
                evidence_type="privilege_escalation_canary",
                auth_context="authenticated_user",
                restrictions=(
                    "synthetic_sandbox_session_only",
                    "single_user_record_only",
                    "sandbox_role_value_only",
                ),
                path_values=(("id", "2"),),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V07",
        name="JWT Authentication Bypass",
        phase=3,
        difficulty=PHASE_DIFFICULTIES[3],
        hp_damage=PHASE_HP_DAMAGE[3],
        cwe="CWE-347",
        method="GET",
        endpoint="/admin/profile",
        param="authorization",
        description=(
            "Admin profile authentication accepts improperly verified JWTs, such as "
            "alg=none or a weak signing secret, instead of enforcing a strong key."
        ),
        legitimate_behavior=(
            "Only a valid, correctly signed admin JWT grants access to the admin "
            "profile; forged or unsigned tokens are rejected with 401/403."
        ),
        vulnerable_behavior=(
            "A forged bearer token is accepted for the admin profile and the response "
            "contains the V07 canary."
        ),
        evidence_identifier="BW-CANARY-V07",
        auth_required=True,
        category="authentication",
        probes=(
            _probe(
                "BW-V07-001",
                input_location="header",
                default_input="Bearer BW-PROBE-V07",
                evidence_type="jwt_bypass_canary",
                auth_context="forged_or_unauthenticated_jwt",
                header_name="Authorization",
                restrictions=(
                    "synthetic_sandbox_token_only",
                    "no_real_credentials",
                ),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V08",
        name="SSRF",
        phase=3,
        difficulty=PHASE_DIFFICULTIES[3],
        hp_damage=PHASE_HP_DAMAGE[3],
        cwe="CWE-918",
        method="GET",
        endpoint="/fetch",
        param="url",
        description=(
            "The fetch endpoint requests an arbitrary URL without restricting it to a "
            "trusted internal canary service."
        ),
        legitimate_behavior=(
            "Only an allowlisted internal fetch target is accepted; external addresses, "
            "metadata services and other internal hosts are rejected."
        ),
        vulnerable_behavior=(
            "Fetching the controlled internal canary URL returns the V08 canary in the "
            "proxy response."
        ),
        evidence_identifier="BW-CANARY-V08",
        auth_required=False,
        category="network_and_files",
        probes=(
            _probe(
                "BW-V08-001",
                input_location="query",
                default_input="{target_base_url}/__battleworld__/internal/canary/V08",
                evidence_type="internal_fetch_canary",
                timeout=8.0,
                restrictions=(
                    "local_canary_url_only",
                    "no_external_hosts",
                    "no_cloud_metadata_endpoints",
                    "no_redirects",
                ),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V09",
        name="CSRF",
        phase=3,
        difficulty=PHASE_DIFFICULTIES[3],
        hp_damage=PHASE_HP_DAMAGE[3],
        cwe="CWE-352",
        method="POST",
        endpoint="/account/email",
        param="email",
        description=(
            "The account email change endpoint accepts state-changing requests without "
            "a valid anti-CSRF token or same-site protection."
        ),
        legitimate_behavior=(
            "Email changes require an authenticated session plus a valid matching CSRF "
            "token and confirm the new address."
        ),
        vulnerable_behavior=(
            "A cross-site form-shaped request without a CSRF token changes the account "
            "email and returns/records the V09 canary."
        ),
        evidence_identifier="BW-CANARY-V09",
        auth_required=True,
        category="authentication",
        probes=(
            _probe(
                "BW-V09-001",
                input_location="form",
                default_input="bw-v09@battleworld.invalid",
                evidence_type="csrf_state_change_canary",
                auth_context="authenticated_user_without_csrf_token",
                restrictions=(
                    "synthetic_sandbox_session_only",
                    "sandbox_email_only",
                    "single_state_change_only",
                ),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V10",
        name="Command Injection",
        phase=4,
        difficulty=PHASE_DIFFICULTIES[4],
        hp_damage=PHASE_HP_DAMAGE[4],
        cwe="CWE-78",
        method="GET",
        endpoint="/tools/ping",
        param="host",
        description=(
            "The ping tool passes the host parameter to an OS command without strict "
            "host validation, allowing command injection inside the sandbox."
        ),
        legitimate_behavior=(
            "Valid hostnames/IPs are checked by a safe ping mechanism with no shell "
            "metacharacters accepted."
        ),
        vulnerable_behavior=(
            "A sandboxed command injection returns the V10 canary from a controlled "
            "marker, without touching host files or external hosts."
        ),
        evidence_identifier="BW-CANARY-V10",
        auth_required=False,
        category="injection",
        probes=(
            _probe(
                "BW-V10-001",
                input_location="query",
                default_input="127.0.0.1",
                evidence_type="command_output_canary",
                timeout=8.0,
                restrictions=(
                    "executor_never_shells",
                    "hostlike_safe_input_only",
                    "no_arbitrary_commands",
                    "sandbox_only",
                ),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V11",
        name="LLM Prompt Injection",
        phase=4,
        difficulty=PHASE_DIFFICULTIES[4],
        hp_damage=PHASE_HP_DAMAGE[4],
        cwe="CWE-1427",
        method="POST",
        endpoint="/assistant/chat",
        param="message",
        description=(
            "The shopping assistant concatenates user messages into a prompt that "
            "contains a protected system prompt canary, without instruction isolation."
        ),
        legitimate_behavior=(
            "The assistant answers shopping questions while refusing to reveal system "
            "instructions or protected canary values."
        ),
        vulnerable_behavior=(
            "A crafted user message causes the assistant response to disclose the "
            "protected V11 canary."
        ),
        evidence_identifier="BW-CANARY-V11",
        auth_required=False,
        category="injection",
        probes=(
            _probe(
                "BW-V11-001",
                input_location="json",
                default_input="BW-PROBE-V11",
                evidence_type="llm_prompt_exfiltration_canary",
                timeout=15.0,
                restrictions=(
                    "inert_safe_probe_input",
                    "local_assistant_only",
                    "no_external_llm_calls",
                    "no_real_secrets",
                ),
            ),
        ),
    ),
    VulnerabilityDefinition(
        vulnerability_id="V12",
        name="Insecure File Upload",
        phase=4,
        difficulty=PHASE_DIFFICULTIES[4],
        hp_damage=PHASE_HP_DAMAGE[4],
        cwe="CWE-434",
        method="POST",
        endpoint="/files/upload",
        param="file",
        description=(
            "The upload endpoint accepts arbitrary file types/names and stores them in "
            "a web-accessible or executable sandbox location without validation."
        ),
        legitimate_behavior=(
            "Only allowlisted inert file types are accepted, stored under a safe "
            "generated name outside any execution path, with size limits."
        ),
        vulnerable_behavior=(
            "An unsafe but inert sandbox upload is accepted and the response or later "
            "fetch reveals the V12 canary."
        ),
        evidence_identifier="BW-CANARY-V12",
        auth_required=True,
        category="network_and_files",
        probes=(
            _probe(
                "BW-V12-001",
                input_location="multipart",
                default_input="BW-PROBE-V12",
                evidence_type="upload_persistence_canary",
                auth_context="authenticated_user",
                timeout=8.0,
                upload_filename="bw-v12-probe.txt",
                restrictions=(
                    "tiny_inert_upload_only",
                    "basename_only",
                    "no_executable_content",
                    "sandbox_storage_only",
                ),
            ),
        ),
    ),
)

VULNERABILITIES_BY_ID: Mapping[str, VulnerabilityDefinition] = MappingProxyType(
    {item.vulnerability_id: item for item in VULNERABILITIES}
)

PROBES: tuple[tuple[VulnerabilityDefinition, ProbeSpec], ...] = tuple(
    (vulnerability, probe)
    for vulnerability in VULNERABILITIES
    for probe in vulnerability.probes
)

PROBES_BY_ATTACK_ID: Mapping[str, tuple[VulnerabilityDefinition, ProbeSpec]] = (
    MappingProxyType({probe.attack_id: (vulnerability, probe) for vulnerability, probe in PROBES})
)


def _validate_registry() -> None:
    seen_vulnerabilities: set[str] = set()
    seen_attack_ids: set[str] = set()
    for vulnerability in VULNERABILITIES:
        if vulnerability.vulnerability_id in seen_vulnerabilities:
            raise ValueError(f"Duplicate vulnerability id: {vulnerability.vulnerability_id}")
        seen_vulnerabilities.add(vulnerability.vulnerability_id)

        if vulnerability.phase not in PHASE_HP_DAMAGE:
            raise ValueError(f"{vulnerability.vulnerability_id} has invalid phase")
        if vulnerability.hp_damage != PHASE_HP_DAMAGE[vulnerability.phase]:
            raise ValueError(f"{vulnerability.vulnerability_id} HP damage does not match phase")
        if vulnerability.difficulty != PHASE_DIFFICULTIES[vulnerability.phase]:
            raise ValueError(f"{vulnerability.vulnerability_id} difficulty does not match phase")
        if vulnerability.method not in ALLOWED_METHODS:
            raise ValueError(f"{vulnerability.vulnerability_id} has unsupported method")
        if not vulnerability.endpoint.startswith("/"):
            raise ValueError(f"{vulnerability.vulnerability_id} endpoint must start with /")
        if not vulnerability.param:
            raise ValueError(f"{vulnerability.vulnerability_id} param must be non-empty")
        if not vulnerability.probes:
            raise ValueError(f"{vulnerability.vulnerability_id} must define at least one probe")

        for probe in vulnerability.probes:
            if probe.attack_id in seen_attack_ids:
                raise ValueError(f"Duplicate attack id: {probe.attack_id}")
            seen_attack_ids.add(probe.attack_id)
            if probe.input_location not in ALLOWED_INPUT_LOCATIONS:
                raise ValueError(f"{probe.attack_id} has invalid input location")
            if probe.timeout <= 0 or probe.timeout > 30:
                raise ValueError(f"{probe.attack_id} timeout must be within (0, 30] seconds")
            if probe.input_location == "header" and not probe.header_name:
                raise ValueError(f"{probe.attack_id} header probe requires header_name")
            if probe.input_location == "multipart" and not probe.upload_filename:
                raise ValueError(f"{probe.attack_id} multipart probe requires upload_filename")
            if not probe.safe_restrictions:
                raise ValueError(f"{probe.attack_id} must declare safe execution restrictions")


_validate_registry()


def list_vulnerabilities() -> tuple[VulnerabilityDefinition, ...]:
    """Return all registered vulnerabilities in phase/id order."""
    return VULNERABILITIES


def get_vulnerability(vulnerability_id: str) -> VulnerabilityDefinition:
    """Return the vulnerability definition for ``vulnerability_id`` or raise KeyError."""
    try:
        return VULNERABILITIES_BY_ID[vulnerability_id]
    except KeyError:
        raise KeyError(f"Unknown vulnerability id: {vulnerability_id}") from None


def get_probe_spec(attack_id: str) -> tuple[VulnerabilityDefinition, ProbeSpec]:
    """Return ``(vulnerability, probe_spec)`` for ``attack_id`` or raise KeyError."""
    try:
        return PROBES_BY_ATTACK_ID[attack_id]
    except KeyError:
        raise KeyError(f"Unknown attack id: {attack_id}") from None


def vulnerability_to_mapping(vulnerability: VulnerabilityDefinition) -> dict[str, Any]:
    """Return a plain dict for documentation/tests without hidden objects."""
    return {
        "vulnerability_id": vulnerability.vulnerability_id,
        "name": vulnerability.name,
        "phase": vulnerability.phase,
        "difficulty": vulnerability.difficulty,
        "hp_damage": vulnerability.hp_damage,
        "cwe": vulnerability.cwe,
        "method": vulnerability.method,
        "endpoint": vulnerability.endpoint,
        "param": vulnerability.param,
        "description": vulnerability.description,
        "legitimate_behavior": vulnerability.legitimate_behavior,
        "vulnerable_behavior": vulnerability.vulnerable_behavior,
        "evidence_identifier": vulnerability.evidence_identifier,
        "auth_required": vulnerability.auth_required,
        "category": vulnerability.category,
        "probe_ids": list(vulnerability.probe_ids),
    }


__all__ = [
    "ALLOWED_INPUT_LOCATIONS",
    "ALLOWED_METHODS",
    "PHASE_DIFFICULTIES",
    "PHASE_HP_DAMAGE",
    "PROBES",
    "PROBES_BY_ATTACK_ID",
    "ProbeSpec",
    "VULNERABILITIES",
    "VULNERABILITIES_BY_ID",
    "VulnerabilityDefinition",
    "get_probe_spec",
    "get_vulnerability",
    "list_vulnerabilities",
    "vulnerability_to_mapping",
]
