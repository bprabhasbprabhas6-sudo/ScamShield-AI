"""User feedback and suspicious-content reports."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, status

from ...deps import CurrentUser, DbSession
from ...schemas import FeedbackRequest, ReportRequest
from ...security import ValidationError
from ...services.admin_service import create_report
from ...services.scan_service import add_feedback, list_scans

router = APIRouter(prefix="/api/v1", tags=["feedback"])


@router.post("/feedback", status_code=status.HTTP_201_CREATED)
def submit_feedback(payload: FeedbackRequest, user: CurrentUser, db: DbSession) -> dict:
    try:
        feedback = add_feedback(
            db,
            scan_id=payload.scan_id,
            user_id=user.id,
            rating=payload.rating,
            verdict_correct=payload.verdict_correct,
            comment=payload.comment,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    return {
        "id": feedback.id,
        "scan_id": feedback.scan_id,
        "rating": feedback.rating,
        "verdict_correct": feedback.verdict_correct,
        "created_at": feedback.created_at.isoformat() + "Z",
    }


@router.get("/feedback/mine")
def my_feedback(
    user: CurrentUser,
    db: DbSession,
    limit: int = Query(default=20, ge=1, le=100),
) -> dict:
    scans, _ = list_scans(db, user.id, limit=limit)
    entries = []
    for scan in scans:
        for item in scan.feedback:
            if item.user_id == user.id:
                entries.append(
                    {
                        "id": item.id,
                        "scan_id": scan.id,
                        "scan_kind": scan.kind,
                        "rating": item.rating,
                        "verdict_correct": item.verdict_correct,
                        "comment": item.comment,
                        "created_at": item.created_at.isoformat() + "Z",
                    }
                )
    entries.sort(key=lambda e: e["created_at"], reverse=True)
    return {"items": entries[:limit], "total": len(entries)}


@router.post("/reports", status_code=status.HTTP_201_CREATED)
def report_content(payload: ReportRequest, user: CurrentUser, db: DbSession) -> dict:
    try:
        return create_report(
            db, user_id=user.id, kind=payload.kind, content=payload.content, description=payload.description
        )
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
