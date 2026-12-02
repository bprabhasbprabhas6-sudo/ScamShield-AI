"""Scan execution, history, dashboards and feedback."""

from __future__ import annotations

import hashlib
from datetime import timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from ..detection import analyse
from ..detection.models import registry
from ..models import (
    Bookmark,
    Feedback,
    KnownThreat,
    Notification,
    Scan,
    ScanResult,
    ThreatIndicator,
    User,
    utcnow,
)
from ..security import ValidationError


def _content_hash(kind: str, content: str) -> str:
    return hashlib.sha256(f"{kind}:{content}".encode("utf-8", "ignore")).hexdigest()


def run_scan(
    db: Session,
    *,
    user_id: str | None,
    kind: str,
    content: str,
    meta: dict | None = None,
    source_ip: str = "",
    network: bool | None = None,
) -> Scan:
    bundle = analyse(db, kind, content, network_enabled=network)
    scan = Scan(
        user_id=user_id,
        kind=kind,
        content=content,
        content_hash=_content_hash(kind, content),
        input_meta={**(meta or {}), "source_ip_hint": source_ip[:64]},
    )
    db.add(scan)
    db.flush()

    result = ScanResult(
        scan_id=scan.id,
        label=bundle.label,
        risk_score=bundle.risk_score,
        risk_level=bundle.risk_level,
        ml_probability=bundle.ml_probability,
        model_version=bundle.model_version,
        explanation=bundle.explanation,
        breakdown=bundle.breakdown,
        recommendations=list(bundle.recommendations),
    )
    db.add(result)
    for indicator in bundle.indicators:
        db.add(
            ThreatIndicator(
                scan_id=scan.id,
                code=indicator.code,
                title=indicator.title,
                category=indicator.category,
                severity=indicator.severity,
                evidence=indicator.evidence[:4000],
                explanation=indicator.explanation,
                weight=indicator.points,
                source=indicator.source,
            )
        )
    # Persist the rich context (feature contributions, highlights) with the scan.
    scan.input_meta = {**scan.input_meta, "analysis": bundle.details}

    if user_id and bundle.risk_level in {"high", "critical"}:
        db.add(
            Notification(
                user_id=user_id,
                title=f"{bundle.risk_level.title()} risk detected",
                body=(
                    f"A {kind.upper()} scan scored {bundle.risk_score}/100. "
                    "Review the recommended safety actions before interacting."
                ),
                level="warning" if bundle.risk_level == "high" else "danger",
            )
        )
    db.commit()
    db.refresh(scan)
    return scan


def _scan_query(user_id: str | None):
    query = select(Scan).options(selectinload(Scan.result), selectinload(Scan.indicators), selectinload(Scan.feedback))
    if user_id is not None:
        query = query.where(Scan.user_id == user_id)
    return query


def get_scan(db: Session, scan_id: str, user_id: str | None, *, is_admin: bool = False) -> Scan | None:
    query = _scan_query(None if is_admin else user_id).where(Scan.id == scan_id)
    return db.scalar(query)


def list_scans(
    db: Session,
    user_id: str,
    *,
    limit: int = 20,
    offset: int = 0,
    kind: str | None = None,
    level: str | None = None,
    search: str | None = None,
    bookmarked_only: bool = False,
    is_admin: bool = False,
) -> tuple[list[Scan], int]:
    query = _scan_query(None if is_admin else user_id).join(ScanResult, ScanResult.scan_id == Scan.id)
    if kind:
        query = query.where(Scan.kind == kind)
    if level:
        query = query.where(ScanResult.risk_level == level)
    if search:
        pattern = f"%{search.strip()[:80]}%"
        query = query.where(or_(Scan.content.ilike(pattern), ScanResult.explanation.ilike(pattern)))
    if bookmarked_only and not is_admin:
        query = query.join(Bookmark, Bookmark.scan_id == Scan.id).where(Bookmark.user_id == user_id)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = list(db.scalars(query.order_by(Scan.created_at.desc()).limit(min(limit, 100)).offset(offset)).all())
    return items, int(total)


def scan_summary(scan: Scan, bookmarked: bool = False) -> dict:
    result = scan.result
    preview = scan.content.replace("\n", " ").strip()
    return {
        "id": scan.id,
        "kind": scan.kind,
        "content_preview": preview[:180] + ("…" if len(preview) > 180 else ""),
        "created_at": scan.created_at.isoformat() + "Z",
        "risk_score": result.risk_score if result else 0,
        "risk_level": result.risk_level if result else "unknown",
        "label": result.label if result else "unknown",
        "top_indicator": scan.indicators[0].title if scan.indicators else "",
        "indicator_count": len(scan.indicators),
        "bookmarked": bookmarked,
    }


def scan_to_dict(scan: Scan, bookmarked: bool = False) -> dict:
    result = scan.result
    analysis = (scan.input_meta or {}).get("analysis", {})
    return {
        **scan_summary(scan, bookmarked),
        "content": scan.content,
        "meta": {k: v for k, v in (scan.input_meta or {}).items() if k != "analysis"},
        "result": {
            "label": result.label,
            "risk_score": result.risk_score,
            "risk_level": result.risk_level,
            "ml_probability": round(result.ml_probability, 4),
            "model_version": result.model_version,
            "explanation": result.explanation,
            "recommendations": list(result.recommendations or []),
            "breakdown": result.breakdown,
        }
        if result
        else None,
        "indicators": [
            {
                "code": ind.code,
                "title": ind.title,
                "category": ind.category,
                "severity": ind.severity,
                "evidence": ind.evidence,
                "explanation": ind.explanation,
                "weight": ind.weight,
                "source": ind.source,
            }
            for ind in scan.indicators
        ],
        "details": analysis,
        "feedback": [
            {
                "id": f.id,
                "rating": f.rating,
                "verdict_correct": f.verdict_correct,
                "comment": f.comment,
                "created_at": f.created_at.isoformat() + "Z",
            }
            for f in scan.feedback
        ],
    }


def toggle_bookmark(db: Session, scan_id: str, user_id: str) -> bool:
    existing = db.scalar(select(Bookmark).where(Bookmark.scan_id == scan_id, Bookmark.user_id == user_id))
    if existing:
        db.delete(existing)
        db.commit()
        return False
    db.add(Bookmark(scan_id=scan_id, user_id=user_id))
    db.commit()
    return True


def is_bookmarked(db: Session, scan_id: str, user_id: str) -> bool:
    return db.scalar(select(Bookmark.id).where(Bookmark.scan_id == scan_id, Bookmark.user_id == user_id)) is not None


def delete_scan(db: Session, scan_id: str, user_id: str, *, is_admin: bool = False) -> bool:
    scan = get_scan(db, scan_id, user_id, is_admin=is_admin)
    if scan is None:
        return False
    db.delete(scan)
    db.commit()
    return True


def delete_all_scans(db: Session, user_id: str) -> int:
    scans = list(db.scalars(select(Scan).where(Scan.user_id == user_id)).all())
    for scan in scans:
        db.delete(scan)
    db.commit()
    return len(scans)


def add_feedback(
    db: Session,
    *,
    scan_id: str | None,
    user_id: str | None,
    rating: int,
    verdict_correct: bool | None,
    comment: str = "",
) -> Feedback:
    if rating < 1 or rating > 5:
        raise ValidationError("rating must be between 1 and 5")
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise ValidationError("scan not found")
        if user_id is not None and scan.user_id not in (None, user_id):
            raise ValidationError("you can only give feedback on your own scans")
    feedback = Feedback(
        scan_id=scan_id,
        user_id=user_id,
        rating=rating,
        verdict_correct=verdict_correct,
        comment=(comment or "").strip()[:2000],
    )
    db.add(feedback)
    db.commit()
    db.refresh(feedback)
    return feedback


def _daily_series(db: Session, user_id: str | None, days: int = 14) -> list[dict]:
    since = utcnow() - timedelta(days=days)
    query = (
        select(Scan.created_at, ScanResult.risk_level)
        .join(ScanResult, ScanResult.scan_id == Scan.id)
        .where(Scan.created_at >= since)
    )
    if user_id is not None:
        query = query.where(Scan.user_id == user_id)
    buckets: dict[str, dict] = {}
    today = utcnow().date()
    for offset in range(days - 1, -1, -1):
        key = (today - timedelta(days=offset)).isoformat()
        buckets[key] = {"date": key, "count": 0, "high_risk": 0, "score_sum": 0}
    for created_at, level in db.execute(query).all():
        key = created_at.date().isoformat()
        bucket = buckets.get(key)
        if bucket is None:
            continue
        bucket["count"] += 1
        if level in {"high", "critical"}:
            bucket["high_risk"] += 1
    return [{"date": b["date"], "count": b["count"], "high_risk": b["high_risk"]} for b in buckets.values()]


def dashboard_stats(db: Session, *, user_id: str | None = None, admin: bool = False) -> dict:
    scan_filter = () if user_id is None else (Scan.user_id == user_id,)
    total_scans = db.scalar(select(func.count()).select_from(Scan).where(*scan_filter)) or 0

    by_level: dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    by_kind: dict[str, int] = {"url": 0, "sms": 0, "email": 0}
    avg_score = 0.0
    if total_scans:
        level_rows = db.execute(
            select(ScanResult.risk_level, func.count())
            .join(Scan, Scan.id == ScanResult.scan_id)
            .where(*scan_filter)
            .group_by(ScanResult.risk_level)
        ).all()
        for level, count in level_rows:
            by_level[level] = int(count)
        kind_rows = db.execute(select(Scan.kind, func.count()).where(*scan_filter).group_by(Scan.kind)).all()
        for kind, count in kind_rows:
            by_kind[kind] = int(count)
        avg_score = round(
            float(
                db.scalar(
                    select(func.avg(ScanResult.risk_score))
                    .join(Scan, Scan.id == ScanResult.scan_id)
                    .where(*scan_filter)
                )
                or 0.0
            ),
            1,
        )

    feedback_query = select(Feedback)
    if user_id is not None and not admin:
        feedback_query = feedback_query.where(Feedback.user_id == user_id)
    feedback_rows = list(db.scalars(feedback_query).all())
    verdicts = [f.verdict_correct for f in feedback_rows if f.verdict_correct is not None]
    feedback_summary = {
        "count": len(feedback_rows),
        "average_rating": round(sum(f.rating for f in feedback_rows) / len(feedback_rows), 2) if feedback_rows else 0.0,
        "verdict_accuracy": round(sum(1 for v in verdicts if v) / len(verdicts), 3) if verdicts else None,
        "false_positive_reports": sum(1 for v in verdicts if not v),
    }

    top_indicator_rows = db.execute(
        select(ThreatIndicator.code, ThreatIndicator.title, func.count().label("n"))
        .join(Scan, Scan.id == ThreatIndicator.scan_id)
        .where(*scan_filter)
        .group_by(ThreatIndicator.code, ThreatIndicator.title)
        .order_by(func.count().desc())
        .limit(8)
    ).all()

    recent_query = _scan_query(user_id).join(ScanResult, ScanResult.scan_id == Scan.id)
    recent = list(db.scalars(recent_query.order_by(Scan.created_at.desc()).limit(5)).all())
    bookmarked_ids: set[str] = set()
    if user_id:
        bookmarked_ids = set(db.scalars(select(Bookmark.scan_id).where(Bookmark.user_id == user_id)).all())

    stats = {
        "scope": "admin" if admin else "user",
        "total_scans": int(total_scans),
        "scans_last_7_days": sum(b["count"] for b in _daily_series(db, user_id, 7)),
        "by_level": by_level,
        "by_kind": by_kind,
        "average_score": avg_score,
        "high_risk_rate": (round((by_level["high"] + by_level["critical"]) / total_scans, 3) if total_scans else 0.0),
        "feedback": feedback_summary,
        "daily": _daily_series(db, user_id, 14),
        "top_indicators": [
            {"code": code, "title": title, "count": int(count)} for code, title, count in top_indicator_rows
        ],
        "recent_scans": [scan_summary(s, s.id in bookmarked_ids) for s in recent],
        "model_status": registry.status(),
    }

    if admin:
        stats["users"] = {
            "total": int(db.scalar(select(func.count()).select_from(User)) or 0),
            "active": int(db.scalar(select(func.count()).select_from(User).where(User.is_active.is_(True))) or 0),
            "admins": int(db.scalar(select(func.count()).select_from(User).where(User.role == "admin")) or 0),
        }
        stats["threats"] = {
            "total": int(db.scalar(select(func.count()).select_from(KnownThreat)) or 0),
            "active": int(
                db.scalar(select(func.count()).select_from(KnownThreat).where(KnownThreat.is_active.is_(True))) or 0
            ),
        }
        stats["notifications"] = int(db.scalar(select(func.count()).select_from(Notification)) or 0)
    return stats


def notifications_for(db: Session, user_id: str, limit: int = 10) -> list[dict]:
    rows = db.scalars(
        select(Notification)
        .where(Notification.user_id == user_id)
        .order_by(Notification.created_at.desc())
        .limit(limit)
    ).all()
    return [
        {
            "id": n.id,
            "title": n.title,
            "body": n.body,
            "level": n.level,
            "is_read": n.is_read,
            "created_at": n.created_at.isoformat() + "Z",
        }
        for n in rows
    ]


def mark_notifications_read(db: Session, user_id: str) -> int:
    rows = db.scalars(
        select(Notification).where(Notification.user_id == user_id, Notification.is_read.is_(False))
    ).all()
    for row in rows:
        row.is_read = True
    db.commit()
    return len(rows)
