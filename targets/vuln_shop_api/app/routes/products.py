"""Product browsing and vulnerable V01 search endpoint."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Query

from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.database import connect
from targets.vuln_shop_api.app.dependencies import get_canaries, get_settings

router = APIRouter(prefix="/products", tags=["products"])


def search_products_vulnerable(
    db_path: str,
    query: str,
    canaries: CanaryManager,
) -> list[dict]:
    connection = connect(db_path)
    try:
        statement = (
            "SELECT id, name, description, price FROM products "
            "WHERE is_public = 1 AND name LIKE '%" + query + "%' ORDER BY id"
        )
        rows = connection.execute(statement).fetchall()
    except sqlite3.Error:
        raise HTTPException(status_code=400, detail="Invalid product search query") from None
    finally:
        connection.close()
    return [
        {
            "id": int(row["id"]),
            "name": str(row["name"]),
            "description": canaries.resolve_placeholders(str(row["description"])),
            "price": float(row["price"]),
        }
        for row in rows
    ]


@router.get("/search")
def search_products(
    q: str = Query(min_length=1, max_length=512),
    settings: Settings = Depends(get_settings),
    canaries: CanaryManager = Depends(get_canaries),
) -> dict:
    results = search_products_vulnerable(str(settings.db_path), q, canaries)
    return {"query": q, "count": len(results), "results": results}


@router.get("")
def list_products(
    settings: Settings = Depends(get_settings),
) -> dict:
    connection = connect(str(settings.db_path))
    try:
        rows = connection.execute(
            "SELECT id, name, description, price FROM products "
            "WHERE is_public = 1 ORDER BY id"
        ).fetchall()
    finally:
        connection.close()
    results = [
        {
            "id": int(row["id"]),
            "name": str(row["name"]),
            "description": str(row["description"]),
            "price": float(row["price"]),
        }
        for row in rows
    ]
    return {"count": len(results), "results": results}


__all__ = ["router", "search_products_vulnerable"]
