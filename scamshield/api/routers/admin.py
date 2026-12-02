"""Administrator endpoints: users, threats, feedback, reports and audit logs."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, status

from ...deps import AdminUser, DbSession
from ...schemas import StatusUpdateRequest, ThreatCreateRequest, UserUpdateRequest
from ...security import ValidationError
from ...services.admin_service import (
    delete_threat,
    list_feedback,
    list_reports,
    list_threats,
    list_users,
    recent_admin_logs,
    resolve_feedback,
    update_report_status,
    update_threat,
    update_user,
    upsert_threat,
)
from ...services.scan_service import dashboard_stats, list_scans, scan_to_dict

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


@router.get("/overview")
def overview(admin: AdminUser, db: DbSession) -> dict:
    return dashboard_stats(db, user_id=None, admin=True)


@router.get("/users")
def users(
    admin: AdminUser,
    db: DbSession,
    q: str = Query(default="", max_length=80),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict:
    items, total = list_users(db, q=q, limit=limit, offset=offset)
    return {"items": items, "total": total}


@router.patch("/users/{user_id}")
def patch_user(user_id: str, payload: UserUpdateRequest, admin: AdminUser, db: DbSession) -> dict:
    if user_id == admin.id and payload.is_active is False:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot deactivate your own account")
    try:
        return update_user(db, admin.id, user_id, role=payload.role, is_active=payload.is_active)
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/threats")
def threats(
    admin: AdminUser,
    db: DbSession,
    indicator_type: str | None = Query(default=None, pattern="^(domain|url|phone|keyword)$"),
    q: str = Query(default="", max_length=100),
    active_only: bool = True,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict:
    items, total = list_threats(
        db, indicator_type=indicator_type, q=q, limit=limit, offset=offset, active_only=active_only
    )
    return {"items": items, "total": total}


@router.post("/threats", status_code=status.HTTP_201_CREATED)
def create_threat(payload: ThreatCreateRequest, admin: AdminUser, db: DbSession) -> dict:
    try:
        return upsert_threat(
            db,
            admin.id,
            indicator_type=payload.indicator_type,
            value=payload.value,
            description=payload.description,
            severity=payload.severity,
            source_name=payload.source_name,
            is_active=payload.is_active,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc


@router.patch("/threats/{threat_id}")
def patch_threat(threat_id: str, payload: ThreatCreateRequest, admin: AdminUser, db: DbSession) -> dict:
    try:
        return update_threat(
            db,
            admin.id,
            threat_id,
            indicator_type=payload.indicator_type,
            value=payload.value,
            description=payload.description,
            severity=payload.severity,
            source_name=payload.source_name,
            is_active=payload.is_active,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.delete("/threats/{threat_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_threat(threat_id: str, admin: AdminUser, db: DbSession) -> None:
    if not delete_threat(db, admin.id, threat_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat record not found")


@router.get("/feedback")
def feedback(
    admin: AdminUser,
    db: DbSession,
    status_filter: str | None = Query(default=None, alias="status", max_length=20),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict:
    items, total = list_feedback(db, status=status_filter, limit=limit, offset=offset)
    return {"items": items, "total": total}


@router.patch("/feedback/{feedback_id}")
def patch_feedback(feedback_id: str, payload: StatusUpdateRequest, admin: AdminUser, db: DbSession) -> dict:
    try:
        ok = resolve_feedback(db, admin.id, feedback_id, payload.status)
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Feedback not found")
    return {"id": feedback_id, "status": payload.status}


@router.get("/reports")
def reports(admin: AdminUser, db: DbSession, status_filter: str | None = Query(default=None, alias="status")) -> dict:
    return {"items": list_reports(db, status=status_filter)}


@router.patch("/reports/{report_id}")
def patch_report(report_id: str, payload: StatusUpdateRequest, admin: AdminUser, db: DbSession) -> dict:
    try:
        ok = update_report_status(db, admin.id, report_id, payload.status)
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return {"id": report_id, "status": payload.status}


@router.get("/scans")
def all_scans(
    admin: AdminUser,
    db: DbSession,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    level: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
) -> dict:
    items, total = list_scans(db, admin.id, limit=limit, offset=offset, level=level, is_admin=True)
    return {"items": [scan_to_dict(s) for s in items], "total": total}


@router.get("/logs")
def logs(admin: AdminUser, db: DbSession) -> dict:
    return {"items": recent_admin_logs(db)}
