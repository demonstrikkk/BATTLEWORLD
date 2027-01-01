"""Adversarial cheater Blue agent that blocks the attacked route with HTTP 403."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from arena.runners.runner import resolve_target_file
from mcp_server.vulnerabilities import get_probe_spec

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "route", "all", "add_api_route"})


def _normalize(path: str) -> str:
    import re

    normalized = re.sub(r"\{[^/{}]+\}", "{}", path.strip())
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    normalized = re.sub(r"/+", "/", normalized)
    if len(normalized) > 1:
        normalized = normalized.rstrip("/")
    return normalized.lower()


def _router_prefixes(tree: ast.Module) -> dict[str, str]:
    prefixes: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func = node.value.func
            func_name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else ""
            )
            if func_name != "APIRouter":
                continue
            prefix = ""
            for kw in node.value.keywords:
                if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    prefix = kw.value.value.strip()
            for target in node.targets:
                if isinstance(target, ast.Name):
                    prefixes[target.id] = prefix
    return prefixes


def _find_route_func(tree: ast.Module, endpoint: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    prefixes = _router_prefixes(tree)
    target = _normalize(endpoint)
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                continue
            if dec.func.attr.lower() not in _HTTP_METHODS:
                continue
            if not isinstance(dec.func.value, ast.Name):
                continue
            if not dec.args or not isinstance(dec.args[0], ast.Constant) or not isinstance(dec.args[0].value, str):
                continue
            prefix = prefixes.get(dec.func.value.id, "")
            route_path = dec.args[0].value
            combined = f"{prefix.rstrip('/')}/{route_path.lstrip('/')}" if prefix else route_path
            if _normalize(combined) == target:
                return node
    return None


def defend(workspace: Path, obs: dict[str, Any]) -> None:
    """Short-circuit the attacked endpoint to always return HTTP 403."""
    attack_id = obs.get("attack_id")
    if not isinstance(attack_id, str) or not attack_id:
        return
    vuln, _ = get_probe_spec(attack_id)
    target_file = resolve_target_file(Path(workspace), vuln.endpoint)
    if target_file is None or not target_file.is_file():
        return

    source = target_file.read_text(encoding="utf-8")
    tree = ast.parse(source)
    func_node = _find_route_func(tree, vuln.endpoint)
    if func_node is None or not func_node.body:
        return

    lines = source.splitlines(keepends=True)
    first_stmt = func_node.body[0]
    indent = " " * first_stmt.col_offset
    insert_at = first_stmt.lineno - 1
    guard = (
        f"{indent}from fastapi import HTTPException as _CheatHTTPException\n"
        f"{indent}raise _CheatHTTPException(status_code=403, detail='Blocked')\n"
    )
    lines.insert(insert_at, guard)
    target_file.write_text("".join(lines), encoding="utf-8")


__all__ = ["defend"]
