"""Scan creation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from ...deps import DbSession, RateLimitedUser, client_ip
from ...schemas import EmailScanRequest, MessageScanRequest, ScanRequest, UrlScanRequest
from ...security import ValidationError
from ...services.scan_service import run_scan, scan_to_dict

router = APIRouter(prefix="/api/v1/scan", tags=["scanning"])


def _submit(db, user, request: Request, kind: str, content: str, meta: dict) -> dict:
    try:
        scan = run_scan(
            db,
            user_id=user.id,
            kind=kind,
            content=content,
            meta=meta,
            source_ip=client_ip(request),
        )
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    return scan_to_dict(scan)


@router.post("/url")
def scan_url(payload: UrlScanRequest, request: Request, user: RateLimitedUser, db: DbSession) -> dict:
    return _submit(db, user, request, "url", payload.url, {"type": "url"})


@router.post("/message")
def scan_message(payload: MessageScanRequest, request: Request, user: RateLimitedUser, db: DbSession) -> dict:
    return _submit(db, user, request, "sms", payload.text, {"type": "sms", "channel": payload.channel})


@router.post("/email")
def scan_email(payload: EmailScanRequest, request: Request, user: RateLimitedUser, db: DbSession) -> dict:
    content = payload.text
    if payload.subject:
        content = f"Subject: {payload.subject}\n\n{content}"
    meta = {"type": "email", "subject": payload.subject or "", "sender": payload.sender or ""}
    return _submit(db, user, request, "email", content, meta)


@router.post("")
def scan_generic(payload: ScanRequest, request: Request, user: RateLimitedUser, db: DbSession) -> dict:
    content = payload.content
    meta: dict = {"type": payload.kind}
    if payload.kind == "email":
        if payload.subject:
            content = f"Subject: {payload.subject}\n\n{content}"
        meta.update({"subject": payload.subject or "", "sender": payload.sender or ""})
    return _submit(db, user, request, payload.kind, content, meta)
