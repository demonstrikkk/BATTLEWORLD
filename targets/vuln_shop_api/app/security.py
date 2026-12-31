"""Password hashing and synthetic JWT helpers for the sandbox target."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

PBKDF2_ITERATIONS = 60_000
MAX_TOKEN_CHARS = 4096


def hash_password(password: str) -> str:
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}$"
        f"{base64.urlsafe_b64encode(salt).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(digest).decode('ascii')}"
    )


def verify_password(password: str, encoded: str) -> bool:
    if not isinstance(password, str) or not isinstance(encoded, str):
        return False
    try:
        algorithm, iterations_raw, salt_raw, digest_raw = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations_raw)
        if iterations <= 0 or iterations > 1_000_000:
            return False
        salt = base64.urlsafe_b64decode(salt_raw.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_raw.encode("ascii"))
    except (ValueError, TypeError):
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(candidate, expected)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _encode_json(part: dict[str, Any]) -> str:
    raw = json.dumps(part, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _b64url_encode(raw)


def create_signed_jwt(secret: str, claims: dict[str, Any]) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    header_part = _encode_json(header)
    payload_part = _encode_json(claims)
    signing_input = f"{header_part}.{payload_part}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_part}.{payload_part}.{_b64url_encode(signature)}"


def create_forged_admin_jwt(issuer: str = "battleworld") -> str:
    header = {"alg": "none", "typ": "JWT"}
    claims = {
        "sub": "admin",
        "role": "admin",
        "iss": issuer,
        "iat": int(time.time()),
    }
    return f"{_encode_json(header)}.{_encode_json(claims)}."


def _safe_json_object(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def decode_jwt_parts(
    token: str,
) -> tuple[dict[str, Any], dict[str, Any], str, str] | None:
    if (
        not isinstance(token, str)
        or not token
        or len(token) > MAX_TOKEN_CHARS
        or any(char in token for char in "\r\n\x00")
    ):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = _safe_json_object(_b64url_decode(parts[0]))
        claims = _safe_json_object(_b64url_decode(parts[1]))
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    if header is None or claims is None:
        return None
    return header, claims, f"{parts[0]}.{parts[1]}", parts[2]


def verify_hs256_signature(secret: str, signing_input: str, signature: str) -> bool:
    expected = hmac.new(
        secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
    ).digest()
    try:
        supplied = _b64url_decode(signature)
    except (ValueError, TypeError, UnicodeDecodeError):
        return False
    return hmac.compare_digest(expected, supplied)


__all__ = [
    "MAX_TOKEN_CHARS",
    "PBKDF2_ITERATIONS",
    "create_forged_admin_jwt",
    "create_signed_jwt",
    "decode_jwt_parts",
    "hash_password",
    "verify_hs256_signature",
    "verify_password",
]
