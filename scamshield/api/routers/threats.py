"""Threat-intelligence browsing for authenticated users."""

from __future__ import annotations

from fastapi import APIRouter, Query

from ...deps import CurrentUser, DbSession
from ...services.admin_service import list_threats

router = APIRouter(prefix="/api/v1/threats", tags=["threat intelligence"])


@router.get("")
def browse_threats(
    user: CurrentUser,
    db: DbSession,
    indicator_type: str | None = Query(default=None, pattern="^(domain|url|phone|keyword)$"),
    q: str = Query(default="", max_length=100),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict:
    items, total = list_threats(db, indicator_type=indicator_type, q=q, limit=limit, offset=offset, active_only=True)
    return {"items": items, "total": total, "limit": limit, "offset": offset}
