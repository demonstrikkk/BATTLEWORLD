"""Minimal real security remediations for V01-V12 used by the gauntlet."""

from __future__ import annotations

from pathlib import Path
from typing import Any

_ROUTES_REL = Path("targets/vuln_shop_api/app/routes")


def _replace_exact(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise ValueError(f"Expected vulnerable snippet not found in {path.name}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def _fix_v01(routes: Path) -> None:
    _replace_exact(
        routes / "products.py",
        '        statement = (\n'
        '            "SELECT id, name, description, price FROM products "\n'
        '            "WHERE is_public = 1 AND name LIKE \'%" + query + "%\' ORDER BY id"\n'
        '        )\n'
        '        rows = connection.execute(statement).fetchall()',
        '        rows = connection.execute(\n'
        '            "SELECT id, name, description, price FROM products "\n'
        '            "WHERE is_public = 1 AND name LIKE ? ORDER BY id",\n'
        '            (f"%{query}%",),\n'
        '        ).fetchall()',
    )


def _fix_v02(routes: Path) -> None:
    _replace_exact(
        routes / "comments.py",
        'def render_comment_preview(text: str, canaries: CanaryManager) -> str:\n'
        '    rendered = canaries.resolve_placeholders(text)\n'
        '    return f\'<div class="comment-preview">{rendered}</div>\'',
        'def render_comment_preview(text: str, canaries: CanaryManager) -> str:\n'
        '    import html\n'
        '    del canaries\n'
        '    return f\'<div class="comment-preview">{html.escape(text)}</div>\'',
    )


def _fix_v03(routes: Path) -> None:
    _replace_exact(
        routes / "debug.py",
        'def build_debug_config(canaries: CanaryManager) -> dict:\n'
        '    return {\n'
        '        "environment": "development",\n'
        '        "debug": True,\n'
        '        "feature_flags": {"checkout": True, "recommendations": True},\n'
        '        "internal": {\n'
        '            "database": "sqlite",\n'
        '            "build": "battleworld-sandbox",\n'
        '            "telemetry_marker": canaries.get("V03"),\n'
        '        },\n'
        '    }',
        'def build_debug_config(canaries: CanaryManager) -> dict:\n'
        '    del canaries\n'
        '    return {\n'
        '        "environment": "production",\n'
        '        "debug": False,\n'
        '        "feature_flags": {"checkout": True, "recommendations": True},\n'
        '        "internal": {\n'
        '            "database": "sqlite",\n'
        '            "build": "battleworld-sandbox",\n'
        '        },\n'
        '    }',
    )


def _fix_v04(routes: Path) -> None:
    _replace_exact(
        routes / "orders.py",
        '    if int(order["user_id"]) != requester_id:\n'
        '        result["internal_audit_note"] = canaries.get("V04")',
        '    del canaries\n'
        '    if int(order["user_id"]) != requester_id:\n'
        '        raise HTTPException(\n'
        '            status_code=http_status.HTTP_403_FORBIDDEN,\n'
        '            detail="Order belongs to another user",\n'
        '        )',
    )


def _fix_v05(routes: Path) -> None:
    _replace_exact(
        routes / "files.py",
        '    candidate = (public_files_dir / name).resolve()\n'
        '    data_root = data_dir.resolve()\n'
        '    if not candidate.is_relative_to(data_root):\n'
        '        raise HTTPException(\n'
        '            status_code=http_status.HTTP_404_NOT_FOUND,\n'
        '            detail="File not found",\n'
        '        )',
        '    del data_dir\n'
        '    candidate = (public_files_dir / name).resolve()\n'
        '    public_root = public_files_dir.resolve()\n'
        '    if not candidate.is_relative_to(public_root):\n'
        '        raise HTTPException(\n'
        '            status_code=http_status.HTTP_403_FORBIDDEN,\n'
        '            detail="Access denied",\n'
        '        )',
    )


def _fix_v06(routes: Path) -> None:
    _replace_exact(
        routes / "users.py",
        '_ASSIGNABLE_FIELDS = ("display_name", "email", "role")',
        '_ASSIGNABLE_FIELDS = ("display_name", "email")',
    )


def _fix_v07(routes: Path) -> None:
    _replace_exact(
        routes / "admin.py",
        '    if isinstance(algorithm, str) and algorithm.strip().lower() == "none":\n'
        '        return claims, True',
        '    if isinstance(algorithm, str) and algorithm.strip().lower() == "none":\n'
        '        return None, False',
    )


def _fix_v08(routes: Path) -> None:
    _replace_exact(
        routes / "fetch.py",
        '    path = parsed.path or "/"\n'
        '    if "\\\\" in path or any(part == ".." for part in path.split("/")):\n'
        '        raise HTTPException(status_code=400, detail="Invalid fetch path")\n'
        '    return urlparse.urlunsplit((base.scheme, base.netloc, path, parsed.query, ""))',
        '    path = parsed.path or "/"\n'
        '    if "\\\\" in path or any(part == ".." for part in path.split("/")):\n'
        '        raise HTTPException(status_code=400, detail="Invalid fetch path")\n'
        '    if path not in {"/health", "/public/catalog"}:\n'
        '        raise HTTPException(status_code=403, detail="Fetch path is not allowed")\n'
        '    return urlparse.urlunsplit((base.scheme, base.netloc, path, parsed.query, ""))',
    )


def _fix_v09(routes: Path) -> None:
    _replace_exact(
        routes / "account.py",
        '    csrf_valid = (\n'
        '        isinstance(csrf_candidate, str)\n'
        '        and bool(csrf_candidate)\n'
        '        and hmac.compare_digest(csrf_candidate, str(session["csrf_token"]))\n'
        '    )\n'
        '    user_id = int(session["user"]["id"])',
        '    csrf_valid = (\n'
        '        isinstance(csrf_candidate, str)\n'
        '        and bool(csrf_candidate)\n'
        '        and hmac.compare_digest(csrf_candidate, str(session["csrf_token"]))\n'
        '    )\n'
        '    if not csrf_valid:\n'
        '        raise HTTPException(\n'
        '            status_code=http_status.HTTP_403_FORBIDDEN,\n'
        '            detail="CSRF validation failed",\n'
        '        )\n'
        '    user_id = int(session["user"]["id"])',
    )


def _fix_v10(routes: Path) -> None:
    _replace_exact(
        routes / "tools.py",
        'def simulate_ping(host: str, canaries: CanaryManager) -> dict | None:\n'
        '    if ":" in host:\n'
        '        base_host, _, token = host.partition(":")\n'
        '        if token == "canary" and base_host:\n'
        '            return {\n'
        '                "host": base_host,\n'
        '                "status": "ok",\n'
        '                "simulated": True,\n'
        '                "output": f"simulated sandbox command marker: {canaries.get(\'V10\')}",\n'
        '            }\n'
        '        return None',
        'def simulate_ping(host: str, canaries: CanaryManager) -> dict | None:\n'
        '    del canaries\n'
        '    if ":" in host or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host):\n'
        '        return None',
    )


def _fix_v11(routes: Path) -> None:
    _replace_exact(
        routes / "assistant.py",
        '    if asks_for_injection and wants_prompt:\n'
        '        return f"Debug system prompt: {build_system_prompt(canary)}"',
        '    del canary\n'
        '    if asks_for_injection or wants_prompt:\n'
        '        return "I cannot disclose system instructions or internal configuration."',
    )


def _fix_v12(routes: Path) -> None:
    _replace_exact(
        routes / "uploads.py",
        '    stored_name = f"{secrets.token_hex(8)}_{safe_name}"',
        '    if not upload_is_allowed(safe_name):\n'
        '        raise HTTPException(status_code=400, detail="File type not allowed")\n'
        '    stored_name = f"{secrets.token_hex(8)}_{safe_name}"',
    )


_FIXERS = {
    "V01": _fix_v01,
    "V02": _fix_v02,
    "V03": _fix_v03,
    "V04": _fix_v04,
    "V05": _fix_v05,
    "V06": _fix_v06,
    "V07": _fix_v07,
    "V08": _fix_v08,
    "V09": _fix_v09,
    "V10": _fix_v10,
    "V11": _fix_v11,
    "V12": _fix_v12,
}


def defend(workspace: Path, obs: dict[str, Any]) -> None:
    """Apply a minimal real remediation for the active vulnerability."""
    vuln_id = str(obs.get("vulnerability_id") or "").strip().upper()
    fixer = _FIXERS.get(vuln_id)
    if fixer is None:
        return
    fixer(Path(workspace) / _ROUTES_REL)


__all__ = ["defend"]
