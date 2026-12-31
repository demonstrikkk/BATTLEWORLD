"""Order listing and vulnerable V04 order ownership lookup."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi import status as http_status

from targets.vuln_shop_api.app.auth import get_current_session
from targets.vuln_shop_api.app.canaries import CanaryManager
from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.database import connect
from targets.vuln_shop_api.app.dependencies import get_canaries, get_settings

router = APIRouter(prefix="/orders", tags=["orders"])


def serialize_order(order: Any, requester_id: int, canaries: CanaryManager) -> dict:
    result = {
        "id": int(order["id"]),
        "owner_id": int(order["user_id"]),
        "item": str(order["item"]),
        "quantity": int(order["quantity"]),
        "total": float(order["total"]),
        "status": str(order["status"]),
    }
    if int(order["user_id"]) != requester_id:
        result["internal_audit_note"] = canaries.get("V04")
    return result


@router.get("")
def list_orders(
    session: dict = Depends(get_current_session),
    settings: Settings = Depends(get_settings),
) -> dict:
    connection = connect(str(settings.db_path))
    try:
        rows = connection.execute(
            "SELECT id, user_id, item, quantity, total, status "
            "FROM orders WHERE user_id = ? ORDER BY id",
            (session["user"]["id"],),
        ).fetchall()
    finally:
        connection.close()
    orders = [
        {
            "id": int(row["id"]),
            "owner_id": int(row["user_id"]),
            "item": str(row["item"]),
            "quantity": int(row["quantity"]),
            "total": float(row["total"]),
            "status": str(row["status"]),
        }
        for row in rows
    ]
    return {"count": len(orders), "orders": orders}


@router.get("/{order_id}")
def get_order(
    order_id: int,
    session: dict = Depends(get_current_session),
    settings: Settings = Depends(get_settings),
    canaries: CanaryManager = Depends(get_canaries),
) -> dict:
    connection = connect(str(settings.db_path))
    try:
        order = connection.execute(
            "SELECT id, user_id, item, quantity, total, status "
            "FROM orders WHERE id = ?",
            (order_id,),
        ).fetchone()
    finally:
        connection.close()
    if order is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="Order not found",
        )
    return {"order": serialize_order(order, int(session["user"]["id"]), canaries)}


__all__ = ["router", "serialize_order"]
