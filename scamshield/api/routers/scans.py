"""Scan history, reports, bookmarks and retention controls."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Response, status

from ...deps import CurrentUser, DbSession
from ...reports.pdf import build_scan_report_pdf
from ...services.scan_service import (
    delete_all_scans,
    delete_scan,
    get_scan,
    is_bookmarked,
    list_scans,
    scan_summary,
    scan_to_dict,
    toggle_bookmark,
)

router = APIRouter(prefix="/api/v1/scans", tags=["scan history"])


@router.get("/history")
def history(
    user: CurrentUser,
    db: DbSession,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    kind: str | None = Query(default=None, pattern="^(url|sms|email)$"),
    level: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    search: str | None = Query(default=None, max_length=80),
    bookmarked: bool = False,
) -> dict:
    items, total = list_scans(
        db,
        user.id,
        limit=limit,
        offset=offset,
        kind=kind,
        level=level,
        search=search,
        bookmarked_only=bookmarked,
    )
    bookmarked_ids = {scan.id for scan in items if is_bookmarked(db, scan.id, user.id)}
    return {
        "items": [scan_summary(s, s.id in bookmarked_ids) for s in items],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/{scan_id}")
def scan_detail(scan_id: str, user: CurrentUser, db: DbSession) -> dict:
    scan = get_scan(db, scan_id, user.id, is_admin=user.role == "admin")
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan_to_dict(scan, is_bookmarked(db, scan.id, user.id))


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_scan(scan_id: str, user: CurrentUser, db: DbSession) -> None:
    ok = delete_scan(db, scan_id, user.id, is_admin=user.role == "admin")
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")


@router.delete("", status_code=status.HTTP_200_OK)
def remove_all_scans(user: CurrentUser, db: DbSession) -> dict:
    deleted = delete_all_scans(db, user.id)
    return {"deleted": deleted}


@router.post("/{scan_id}/bookmark")
def bookmark(scan_id: str, user: CurrentUser, db: DbSession) -> dict:
    scan = get_scan(db, scan_id, user.id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    active = toggle_bookmark(db, scan_id, user.id)
    return {"scan_id": scan_id, "bookmarked": active}


@router.get("/{scan_id}/report.pdf")
def scan_pdf(scan_id: str, user: CurrentUser, db: DbSession) -> Response:
    scan = get_scan(db, scan_id, user.id, is_admin=user.role == "admin")
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    payload = scan_to_dict(scan, is_bookmarked(db, scan.id, user.id))
    pdf = build_scan_report_pdf(payload)
    filename = f"scamshield-report-{scan.id[:8]}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
