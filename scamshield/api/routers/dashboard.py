"""Dashboard analytics and notifications."""

from __future__ import annotations

from fastapi import APIRouter

from ...deps import CurrentUser, DbSession
from ...services.scan_service import dashboard_stats, mark_notifications_read, notifications_for

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/dashboard/stats")
def stats(user: CurrentUser, db: DbSession) -> dict:
    return dashboard_stats(db, user_id=user.id, admin=user.role == "admin")


@router.get("/notifications")
def notifications(user: CurrentUser, db: DbSession) -> dict:
    items = notifications_for(db, user.id)
    return {"items": items, "unread": sum(1 for item in items if not item["is_read"])}


@router.post("/notifications/read")
def read_notifications(user: CurrentUser, db: DbSession) -> dict:
    return {"updated": mark_notifications_read(db, user.id)}
