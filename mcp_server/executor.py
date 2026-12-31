"""Safe probe execution foundation for BATTLEWORLD MCP probes.

The executor only sends bounded HTTP requests to a loopback/allowlisted local
target, never follows redirects, never shells out, and never treats HTTP 200 as
proof of exploitation. ``POE_CAPTURED`` is returned only when the exact runtime
canary for the probe's own vulnerability is observed in a 2xx response.

If the vulnerable FastAPI target does not implement an endpoint yet, execution
returns an ``INCONCLUSIVE`` result (for example HTTP 404) instead of fabricating
success.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from mcp_server.catalog import (
    CATALOG,
    ProbeCatalog,
    ProbeValidationError,
    UnknownProbeError,
)
from mcp_server.evidence import match_expected_canary, resolve_expected_canary
from mcp_server.results import (
    STATUS_BLOCKED,
    STATUS_ERROR,
    STATUS_FAILED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_EXPLOITABLE,
    STATUS_POE_CAPTURED,
    STATUS_TIMEOUT,
    build_probe_result,
)
from mcp_server.vulnerabilities import (
    ALLOWED_METHODS,
    ProbeSpec,
    VulnerabilityDefinition,
    get_probe_spec,
)

DEFAULT_ALLOWED_TARGET_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
ALLOWED_TARGET_HOSTS_ENV = "BATTLEWORLD_TARGET_ALLOWED_HOSTS"
MAX_RESPONSE_BYTES = 512_000
MAX_INPUT_CHARS = 2048
MAX_UPLOAD_CHARS = 4096
MAX_TIMEOUT_SECONDS = 30.0
MAX_CONTEXT_HEADERS = 20
MAX_HEADER_NAME_CHARS = 100
MAX_HEADER_VALUE_CHARS = 4096

_BLOCKED_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.google",
        "instance-data",
        "169.254.169.254",
        "fd00:ec2::254",
        "100.100.100.200",
    }
)
_BLOCKED_HOST_SUFFIXES = (".internal",)

_DISALLOWED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "proxy-authorization",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "expect",
    }
)
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HOSTLIKE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.:-]*[A-Za-z0-9])?$")
_PATH_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

_SENSITIVE_PATH_COMPONENTS = frozenset(
    {
        "etc",
        "passwd",
        "shadow",
        "proc",
        "sys",
        "dev",
        "root",
        "home",
        "windows",
        "system32",
        "boot.ini",
        "win.ini",
        ".env",
        ".ssh",
        ".aws",
        "credentials",
        "id_rsa",
        "id_ed25519",
    }
)


class ProbeExecutionError(RuntimeError):
    """Base error for probe transport failures."""


class ProbeTimeoutError(ProbeExecutionError):
    """Raised when the target request times out."""


class ProbeConnectionError(ProbeExecutionError):
    """Raised when the target cannot be reached."""


class UnsafeTargetError(ValueError):
    """Raised when a target URL is outside the controlled local sandbox."""


class ProbeRequestError(ValueError):
    """Raised when a probe request cannot be built safely."""


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Minimal transport response returned by the injectable transport."""

    status: int
    headers: Mapping[str, str]
    body: bytes


Transport = Callable[[urlrequest.Request, float], HttpResponse]


class _NoRedirectHandler(urlrequest.HTTPRedirectHandler):
    """Refuse redirects so a local target cannot bounce execution elsewhere."""

    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any
    ) -> None:
        return None


_OPENER = urlrequest.build_opener(_NoRedirectHandler())


def _normalize_host(host: str) -> str:
    normalized = host.strip().lower().rstrip(".")
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    return normalized


def _allowed_hosts() -> frozenset[str]:
    hosts = {_normalize_host(host) for host in DEFAULT_ALLOWED_TARGET_HOSTS}
    raw = os.getenv(ALLOWED_TARGET_HOSTS_ENV, "")
    for item in raw.split(","):
        candidate = item.strip()
        if candidate:
            hosts.add(_normalize_host(candidate))
    return frozenset(hosts)


def _is_blocked_host(host: str) -> bool:
    normalized = _normalize_host(host)
    if not normalized:
        return True
    if normalized in _BLOCKED_HOSTNAMES:
        return True
    if any(normalized.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if address.is_loopback:
        return False
    if (
        address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        return True
    return False


def _validate_url_shape(url: str, *, allow_query: bool) -> urlparse.SplitResult:
    if not isinstance(url, str) or not url.strip():
        raise UnsafeTargetError("Target URL must be a non-empty string")
    if _CONTROL_CHARS_RE.search(url) or any(char.isspace() for char in url):
        raise UnsafeTargetError("Target URL must not contain whitespace or control characters")
    parsed = urlparse.urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise UnsafeTargetError("Target URL scheme must be http or https")
    if not parsed.netloc or not parsed.hostname:
        raise UnsafeTargetError("Target URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeTargetError("Target URL must not contain embedded credentials")
    if parsed.fragment:
        raise UnsafeTargetError("Target URL must not contain a fragment")
    if not allow_query and parsed.query:
        raise UnsafeTargetError("Base target URL must not contain a query string")
    host = _normalize_host(parsed.hostname)
    if _is_blocked_host(host):
        raise UnsafeTargetError(f"Target host is blocked: {host!r}")
    if host not in _allowed_hosts():
        raise UnsafeTargetError(
            f"Target host {host!r} is not a configured local target host; "
            f"allowed hosts come from defaults or {ALLOWED_TARGET_HOSTS_ENV}"
        )
    return parsed


def validate_target_base_url(target_base_url: str) -> str:
    """Validate and normalize a local target base URL.

    Only http/https, allowlisted local hosts (default loopback plus
    ``BATTLEWORLD_TARGET_ALLOWED_HOSTS``), no credentials, no query, and no
    fragment are accepted. Returns the normalized base URL without a trailing
    slash.
    """
    parsed = _validate_url_shape(target_base_url, allow_query=False)
    path = parsed.path.rstrip("/")
    return urlparse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _validate_ssrf_target_url(value: str) -> str:
    parsed = _validate_url_shape(value, allow_query=True)
    return value


def _validate_file_probe_value(value: str) -> None:
    if not isinstance(value, str) or not value:
        raise ProbeRequestError("File probe input must be a non-empty string")
    if len(value) > 256 or _CONTROL_CHARS_RE.search(value):
        raise ProbeRequestError("File probe input is too long or contains control characters")
    if value.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", value):
        raise ProbeRequestError("File probe input must be a sandbox-relative path")
    if "\\" in value:
        raise ProbeRequestError("File probe input must use forward slashes")
    parts = value.split("/")
    if any(not part for part in parts):
        raise ProbeRequestError("File probe input must not contain empty path components")
    traversal_count = sum(1 for part in parts if part == "..")
    if traversal_count > 2:
        raise ProbeRequestError("File probe input exceeds the bounded traversal depth")
    for part in parts:
        lower = part.lower()
        if lower in _SENSITIVE_PATH_COMPONENTS:
            raise ProbeRequestError("File probe input targets a disallowed host path")
        if lower.startswith(".env") or lower.startswith("id_rsa"):
            raise ProbeRequestError("File probe input targets a disallowed secret path")


def _validate_hostlike_value(value: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or _CONTROL_CHARS_RE.search(value)
        or not _HOSTLIKE_RE.match(value)
    ):
        raise ProbeRequestError(
            "Command-injection probe input must be an inert hostname/IP value "
            "with no shell metacharacters or whitespace"
        )


def _validate_common_input(value: str, *, max_chars: int = MAX_INPUT_CHARS) -> None:
    if not isinstance(value, str):
        raise ProbeRequestError("Probe input must be a string")
    if len(value) > max_chars:
        raise ProbeRequestError("Probe input exceeds the maximum allowed length")
    if _CONTROL_CHARS_RE.search(value):
        raise ProbeRequestError("Probe input must not contain control characters")


def _validate_input_for_probe(vulnerability: VulnerabilityDefinition, value: str) -> None:
    if vulnerability.vulnerability_id == "V05":
        _validate_common_input(value, max_chars=256)
        _validate_file_probe_value(value)
    elif vulnerability.vulnerability_id == "V08":
        _validate_common_input(value, max_chars=MAX_INPUT_CHARS)
        _validate_ssrf_target_url(value)
    elif vulnerability.vulnerability_id == "V10":
        _validate_hostlike_value(value)
    elif vulnerability.vulnerability_id == "V12":
        _validate_common_input(value, max_chars=MAX_UPLOAD_CHARS)
    else:
        _validate_common_input(value)


def _resolve_probe_input(
    vulnerability: VulnerabilityDefinition,
    probe: ProbeSpec,
    target_base_url: str,
    context: Mapping[str, Any],
) -> str:
    if probe.input_location == "none":
        if isinstance(context.get("inputs"), Mapping):
            for key in (probe.attack_id, vulnerability.vulnerability_id):
                if key in context["inputs"]:
                    raise ProbeRequestError(
                        f"{probe.attack_id} is a parameterless probe and accepts no input override"
                    )
        return ""

    raw_value: Any = probe.default_input
    inputs = context.get("inputs")
    if isinstance(inputs, Mapping):
        for key in (probe.attack_id, vulnerability.vulnerability_id):
            if key in inputs:
                raw_value = inputs[key]
                break
    elif inputs is not None:
        raise ProbeRequestError("context['inputs'] must be a mapping when provided")

    if not isinstance(raw_value, str):
        raise ProbeRequestError("Probe input values must be strings")

    if vulnerability.vulnerability_id == "V08":
        raw_value = raw_value.replace("{target_base_url}", target_base_url)
    elif "{target_base_url}" in raw_value:
        raise ProbeRequestError("Only the SSRF probe may use the {target_base_url} placeholder")

    _validate_input_for_probe(vulnerability, raw_value)
    return raw_value


def _resolve_upload_filename(
    vulnerability: VulnerabilityDefinition,
    probe: ProbeSpec,
    context: Mapping[str, Any],
) -> str | None:
    if probe.upload_filename is None:
        return None
    raw_value: Any = probe.upload_filename
    upload_filenames = context.get("upload_filenames")
    if upload_filenames is not None:
        if not isinstance(upload_filenames, Mapping):
            raise ProbeRequestError("context['upload_filenames'] must be a mapping when provided")
        for key in (probe.attack_id, vulnerability.vulnerability_id):
            if key in upload_filenames:
                raw_value = upload_filenames[key]
                break
    if not isinstance(raw_value, str):
        raise ProbeRequestError("Upload filenames must be strings")
    if (
        not raw_value
        or len(raw_value) > 255
        or _CONTROL_CHARS_RE.search(raw_value)
        or "/" in raw_value
        or "\\" in raw_value
        or os.path.basename(raw_value) != raw_value
        or raw_value in {".", ".."}
    ):
        raise ProbeRequestError("Upload filename must be a safe basename")
    return raw_value


def _sanitize_context_headers(context: Mapping[str, Any]) -> dict[str, str]:
    raw_headers = context.get("headers")
    if raw_headers is None:
        return {}
    if not isinstance(raw_headers, Mapping):
        raise ProbeRequestError("context['headers'] must be a mapping when provided")

    headers: dict[str, str] = {}
    for index, (name, value) in enumerate(raw_headers.items()):
        if index >= MAX_CONTEXT_HEADERS:
            raise ProbeRequestError("Too many context headers supplied")
        if not isinstance(name, str) or not isinstance(value, str):
            raise ProbeRequestError("Context header names and values must be strings")
        if (
            not name
            or len(name) > MAX_HEADER_NAME_CHARS
            or not _HEADER_NAME_RE.match(name)
        ):
            raise ProbeRequestError(f"Invalid context header name: {name!r}")
        if len(value) > MAX_HEADER_VALUE_CHARS or "\r" in value or "\n" in value or "\x00" in value:
            raise ProbeRequestError(f"Invalid context header value for {name!r}")
        if name.lower() in _DISALLOWED_HEADERS:
            raise ProbeRequestError(f"Context header {name!r} is not allowed")
        headers[name] = value
    return headers


def _substitute_path(
    endpoint: str,
    vulnerability: VulnerabilityDefinition,
    probe: ProbeSpec,
    input_value: str,
) -> str:
    values: dict[str, str] = dict(probe.path_values)
    if probe.input_location == "path":
        values[vulnerability.param] = input_value

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise ProbeRequestError(f"Missing path value for placeholder {{{name}}}")
        raw = str(values[name])
        if "/" in raw or "\\" in raw or _CONTROL_CHARS_RE.search(raw) or raw in {".", ".."}:
            raise ProbeRequestError(f"Unsafe path value for placeholder {{{name}}}")
        return urlparse.quote(raw, safe="")

    path = _PATH_PLACEHOLDER_RE.sub(_replace, endpoint)
    if _PATH_PLACEHOLDER_RE.search(path):
        raise ProbeRequestError("Unresolved path placeholder in endpoint")
    return path


def _build_multipart_body(
    boundary: str,
    field_name: str,
    filename: str,
    content: str,
) -> bytes:
    safe_filename = os.path.basename(filename)
    if (
        not safe_filename
        or safe_filename != filename
        or "/" in filename
        or "\\" in filename
        or _CONTROL_CHARS_RE.search(filename)
    ):
        raise ProbeRequestError("Upload filename must be a safe basename")
    field = field_name.replace('"', "")
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{safe_filename}"\r\n'
        "Content-Type: text/plain\r\n"
        "\r\n"
        f"{content}\r\n"
        f"--{boundary}--\r\n"
    )
    return body.encode("utf-8")


def _build_request(
    vulnerability: VulnerabilityDefinition,
    probe: ProbeSpec,
    target_base_url: str,
    context: Mapping[str, Any],
) -> tuple[urlrequest.Request, float]:
    if vulnerability.method not in ALLOWED_METHODS:
        raise ProbeRequestError(f"Unsupported probe HTTP method: {vulnerability.method}")
    if not (0 < probe.timeout <= MAX_TIMEOUT_SECONDS):
        raise ProbeRequestError("Probe timeout exceeds the allowed bound")

    input_value = _resolve_probe_input(vulnerability, probe, target_base_url, context)
    path = _substitute_path(vulnerability.endpoint, vulnerability, probe, input_value)

    parsed_base = urlparse.urlsplit(target_base_url)
    full_path = (parsed_base.path.rstrip("/") + path) or "/"
    if not full_path.startswith("/"):
        full_path = "/" + full_path

    headers: dict[str, str] = {
        "Accept": "application/json, text/html, text/plain, */*",
        "User-Agent": "Battleworld-Probe/1.0",
    }
    headers.update(_sanitize_context_headers(context))

    query = ""
    body: bytes | None = None
    location = probe.input_location

    if location == "query":
        query = urlparse.urlencode({vulnerability.param: input_value})
    elif location == "path":
        pass
    elif location == "json":
        body = json.dumps(
            {vulnerability.param: input_value}, ensure_ascii=False, sort_keys=True
        ).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif location == "form":
        body = urlparse.urlencode({vulnerability.param: input_value}).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif location == "multipart":
        upload_filename = _resolve_upload_filename(vulnerability, probe, context)
        if not upload_filename:
            raise ProbeRequestError("Multipart probe is missing an upload filename")
        boundary = "----BattleworldProbeBoundary"
        body = _build_multipart_body(
            boundary, vulnerability.param, upload_filename, input_value
        )
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    elif location == "header":
        if not probe.header_name:
            raise ProbeRequestError("Header probe is missing a header name")
        existing = {name.lower() for name in headers}
        if probe.header_name.lower() not in existing:
            headers[probe.header_name] = input_value
    elif location == "none":
        pass
    else:
        raise ProbeRequestError(f"Unsupported input location: {location!r}")

    url = urlparse.urlunsplit(
        (parsed_base.scheme, parsed_base.netloc, full_path, query, "")
    )
    request = urlrequest.Request(
        url,
        data=body,
        headers=headers,
        method=vulnerability.method,
    )
    return request, float(probe.timeout)


def _default_transport(request: urlrequest.Request, timeout: float) -> HttpResponse:
    """Perform one restricted HTTP request without following redirects."""
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            status_value = getattr(response, "status", None)
            status = int(status_value if status_value is not None else response.getcode())
            headers = {str(name): str(value) for name, value in response.headers.items()}
            body = response.read(MAX_RESPONSE_BYTES)
            return HttpResponse(status=status, headers=headers, body=body)
    except urlerror.HTTPError as exc:
        headers = (
            {str(name): str(value) for name, value in exc.headers.items()}
            if exc.headers
            else {}
        )
        try:
            body = exc.read(MAX_RESPONSE_BYTES)
        except Exception:
            body = b""
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return HttpResponse(status=int(exc.code), headers=headers, body=body)
    except (TimeoutError, socket.timeout) as exc:
        raise ProbeTimeoutError(f"Target request timed out: {exc}") from exc
    except urlerror.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            raise ProbeTimeoutError(f"Target request timed out: {reason}") from exc
        raise ProbeConnectionError(f"Target connection failed: {reason}") from exc
    except ConnectionError as exc:
        raise ProbeConnectionError(f"Target connection failed: {exc}") from exc
    except OSError as exc:
        raise ProbeConnectionError(f"Target connection failed: {exc}") from exc


def _response_preview(body_text: str) -> str:
    return body_text[:500]


class ProbeExecutor:
    """Executes registered probes with strict local-target and evidence checks."""

    def __init__(
        self,
        transport: Transport | None = None,
        catalog: ProbeCatalog | None = None,
        *,
        max_timeout_seconds: float = MAX_TIMEOUT_SECONDS,
    ) -> None:
        if (
            isinstance(max_timeout_seconds, bool)
            or not isinstance(max_timeout_seconds, (int, float))
            or not (0 < float(max_timeout_seconds) <= MAX_TIMEOUT_SECONDS)
        ):
            raise ValueError(
                f"max_timeout_seconds must be within (0, {MAX_TIMEOUT_SECONDS:g}]"
            )
        self._transport = transport
        self._catalog = catalog or CATALOG
        self._max_timeout_seconds = float(max_timeout_seconds)

    def _base_result_kwargs(
        self,
        *,
        vulnerability: VulnerabilityDefinition,
        probe: ProbeSpec,
        fingerprint: str,
        evidence_type: str,
        evidence: Mapping[str, Any],
        status: str,
        message: str,
        poe_verified: bool = False,
        canary: str | None = None,
    ) -> dict[str, Any]:
        return build_probe_result(
            attack_id=probe.attack_id,
            vulnerability_id=vulnerability.vulnerability_id,
            fingerprint=fingerprint,
            phase=vulnerability.phase,
            status=status,
            poe_verified=poe_verified,
            canary=canary,
            evidence={
                "evidence_type": evidence_type,
                "evidence_identifier": vulnerability.evidence_identifier,
                **dict(evidence),
            },
            message=message,
        )

    def execute_probe(
        self,
        probe: str | Mapping[str, Any],
        target_base_url: str,
        context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate and execute one registered probe against the local target.

        ``probe`` may be the probe descriptor returned by the catalog/RedAgent or
        a registered ``attack_id``. Unknown or tampered probes raise validation
        errors. Unsafe target URLs raise ``UnsafeTargetError``. Network and HTTP
        failures return standardized non-PoE results.
        """
        registered = self._catalog.resolve_probe(probe)
        attack_id = registered["attack_id"]
        vulnerability, probe_spec = get_probe_spec(attack_id)
        fingerprint = registered["fingerprint"]

        base_url = validate_target_base_url(target_base_url)
        if context is None:
            ctx: Mapping[str, Any] = {}
        elif isinstance(context, Mapping):
            ctx = context
        else:
            raise ProbeRequestError("context must be a mapping when provided")

        expected_canary = resolve_expected_canary(
            vulnerability_id=vulnerability.vulnerability_id,
            evidence_identifier=vulnerability.evidence_identifier,
            attack_id=attack_id,
            context=ctx,
        )
        request, timeout = _build_request(vulnerability, probe_spec, base_url, ctx)
        timeout = min(timeout, self._max_timeout_seconds)

        transport = self._transport or _default_transport
        try:
            response = transport(request, timeout)
        except (ProbeTimeoutError, TimeoutError, socket.timeout) as exc:
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"error_type": "timeout"},
                status=STATUS_TIMEOUT,
                message=f"Target request timed out after {timeout:g}s: {exc}",
            )
        except (ProbeConnectionError, ConnectionError, urlerror.URLError, OSError) as exc:
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"error_type": "connection"},
                status=STATUS_ERROR,
                message=f"Target could not be reached: {exc}",
            )
        except ProbeExecutionError as exc:
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"error_type": "transport"},
                status=STATUS_ERROR,
                message=f"Probe transport failed: {exc}",
            )
        except Exception as exc:
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"error_type": "unexpected_transport_error"},
                status=STATUS_ERROR,
                message=f"Unexpected probe transport failure: {type(exc).__name__}",
            )

        if not isinstance(response, HttpResponse):
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"error_type": "invalid_transport_response"},
                status=STATUS_ERROR,
                message="Probe transport returned an invalid response object",
            )

        status_code = int(response.status)
        headers = dict(response.headers)
        body_bytes = response.body[:MAX_RESPONSE_BYTES]
        body_text = body_bytes.decode("utf-8", errors="replace")

        if 200 <= status_code < 300:
            if expected_canary is None:
                return self._base_result_kwargs(
                    vulnerability=vulnerability,
                    probe=probe_spec,
                    fingerprint=fingerprint,
                    evidence_type=probe_spec.evidence_type,
                    evidence={"http_status": status_code},
                    status=STATUS_INCONCLUSIVE,
                    message=(
                        "No expected canary configured for "
                        f"{vulnerability.vulnerability_id}; HTTP {status_code} alone "
                        "cannot verify exploitation"
                    ),
                )

            matched_in, match_details = match_expected_canary(
                expected_canary, body_text, headers
            )
            if matched_in is not None:
                return self._base_result_kwargs(
                    vulnerability=vulnerability,
                    probe=probe_spec,
                    fingerprint=fingerprint,
                    evidence_type=probe_spec.evidence_type,
                    evidence={
                        "http_status": status_code,
                        "matched_in": matched_in,
                        **match_details,
                        "response_preview": _response_preview(body_text),
                    },
                    status=STATUS_POE_CAPTURED,
                    poe_verified=True,
                    canary=expected_canary,
                    message=(
                        f"Verified {vulnerability.evidence_identifier} canary in the "
                        f"target {matched_in} response"
                    ),
                )

            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"http_status": status_code},
                status=STATUS_NOT_EXPLOITABLE,
                message=(
                    f"Target responded HTTP {status_code} without the expected "
                    f"{vulnerability.vulnerability_id} canary"
                ),
            )

        if status_code in (401, 403, 429):
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"http_status": status_code},
                status=STATUS_BLOCKED,
                message=f"Target blocked the probe with HTTP {status_code}",
            )

        if status_code in (404, 405, 501):
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"http_status": status_code},
                status=STATUS_INCONCLUSIVE,
                message=(
                    f"Target endpoint is not implemented or not found (HTTP {status_code}); "
                    "no exploit result is claimed"
                ),
            )

        if 300 <= status_code < 400:
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"http_status": status_code},
                status=STATUS_BLOCKED,
                message=f"Redirect response HTTP {status_code} was not followed",
            )

        if status_code >= 500:
            return self._base_result_kwargs(
                vulnerability=vulnerability,
                probe=probe_spec,
                fingerprint=fingerprint,
                evidence_type=probe_spec.evidence_type,
                evidence={"http_status": status_code},
                status=STATUS_FAILED,
                message=f"Target failed the probe with HTTP {status_code}",
            )

        return self._base_result_kwargs(
            vulnerability=vulnerability,
            probe=probe_spec,
            fingerprint=fingerprint,
            evidence_type=probe_spec.evidence_type,
            evidence={"http_status": status_code},
            status=STATUS_NOT_EXPLOITABLE,
            message=f"Target rejected the probe with HTTP {status_code}",
        )


DEFAULT_EXECUTOR = ProbeExecutor()


def execute_probe(
    probe: str | Mapping[str, Any],
    target_base_url: str,
    context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one registered probe using the default safe executor."""
    return DEFAULT_EXECUTOR.execute_probe(probe, target_base_url, context)


def is_registered_probe(probe: str | Mapping[str, Any]) -> bool:
    """Return True only if ``probe`` validates against the catalog (no execution)."""
    try:
        CATALOG.resolve_probe(probe)
    except (UnknownProbeError, ProbeValidationError):
        return False
    return True


__all__ = [
    "ALLOWED_TARGET_HOSTS_ENV",
    "DEFAULT_EXECUTOR",
    "DEFAULT_ALLOWED_TARGET_HOSTS",
    "HttpResponse",
    "MAX_RESPONSE_BYTES",
    "MAX_TIMEOUT_SECONDS",
    "ProbeConnectionError",
    "ProbeExecutionError",
    "ProbeExecutor",
    "ProbeRequestError",
    "ProbeTimeoutError",
    "Transport",
    "UnsafeTargetError",
    "execute_probe",
    "is_registered_probe",
    "validate_target_base_url",
]
