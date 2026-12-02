"""Admin operations: users, threat records, feedback and reports."""

from __future__ import annotations

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..models import (
    AdminLog,
    Feedback,
    KnownThreat,
    Report,
    ThreatSource,
    User,
    utcnow,
)
from ..security import ValidationError
from .auth_service import user_public


def _log(db: Session, actor_id: str | None, action: str, target: str = "", details: dict | None = None) -> None:
    db.add(AdminLog(actor_id=actor_id, action=action, target=target, details=details or {}))


def list_users(db: Session, *, q: str = "", limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
    query = select(User)
    if q:
        pattern = f"%{q.strip()[:80]}%"
        query = query.where(or_(User.email.ilike(pattern), User.full_name.ilike(pattern)))
    total = int(db.scalar(select(func.count()).select_from(query.subquery())) or 0)
    users = list(db.scalars(query.order_by(User.created_at.desc()).limit(min(limit, 200)).offset(offset)).all())
    return [user_public(u) for u in users], total


def update_user(
    db: Session, actor_id: str, user_id: str, *, role: str | None = None, is_active: bool | None = None
) -> dict:
    user = db.get(User, user_id)
    if user is None:
        raise ValidationError("user not found")
    changes: dict = {}
    if role is not None:
        if role not in {"user", "admin"}:
            raise ValidationError("role must be 'user' or 'admin'")
        if user.role != role:
            changes["role"] = {"from": user.role, "to": role}
            user.role = role
    if is_active is not None and user.is_active != is_active:
        changes["is_active"] = {"from": user.is_active, "to": is_active}
        user.is_active = is_active
    if changes:
        _log(db, actor_id, "user.update", user_id, changes)
    db.commit()
    db.refresh(user)
    return user_public(user)


def threat_to_dict(threat: KnownThreat) -> dict:
    return {
        "id": threat.id,
        "indicator_type": threat.indicator_type,
        "value": threat.value,
        "description": threat.description,
        "severity": threat.severity,
        "is_active": threat.is_active,
        "report_count": threat.report_count,
        "last_checked_at": (threat.last_checked_at.isoformat() + "Z") if threat.last_checked_at else None,
        "created_at": threat.created_at.isoformat() + "Z",
        "source": threat.source.name if threat.source else None,
    }


def list_threats(
    db: Session,
    *,
    indicator_type: str | None = None,
    q: str = "",
    limit: int = 50,
    offset: int = 0,
    active_only: bool = True,
) -> tuple[list[dict], int]:
    query = select(KnownThreat)
    if active_only:
        query = query.where(KnownThreat.is_active.is_(True))
    if indicator_type:
        query = query.where(KnownThreat.indicator_type == indicator_type)
    if q:
        pattern = f"%{q.strip()[:100]}%"
        query = query.where(or_(KnownThreat.value.ilike(pattern), KnownThreat.description.ilike(pattern)))
    total = int(db.scalar(select(func.count()).select_from(query.subquery())) or 0)
    rows = list(db.scalars(query.order_by(KnownThreat.created_at.desc()).limit(min(limit, 200)).offset(offset)).all())
    return [threat_to_dict(t) for t in rows], total


def upsert_threat(
    db: Session,
    actor_id: str,
    *,
    indicator_type: str,
    value: str,
    description: str = "",
    severity: str = "high",
    source_name: str = "local-threat-db",
    is_active: bool = True,
) -> dict:
    indicator_type = (indicator_type or "").strip().lower()
    if indicator_type not in {"domain", "url", "phone", "keyword"}:
        raise ValidationError("indicator_type must be domain, url, phone or keyword")
    value = (value or "").strip()[:255]
    if not value:
        raise ValidationError("value is required")
    if severity not in {"low", "medium", "high", "critical"}:
        raise ValidationError("invalid severity")

    source = db.scalar(select(ThreatSource).where(ThreatSource.name == source_name))
    if source is None:
        source = ThreatSource(name=source_name, kind="internal", notes="Created automatically")
        db.add(source)
        db.flush()

    existing = db.scalar(
        select(KnownThreat).where(
            KnownThreat.indicator_type == indicator_type, func.lower(KnownThreat.value) == value.lower()
        )
    )
    if existing:
        existing.description = description or existing.description
        existing.severity = severity
        existing.is_active = is_active
        existing.source_id = source.id
        existing.last_checked_at = utcnow()
        threat = existing
        action = "threat.update"
    else:
        threat = KnownThreat(
            indicator_type=indicator_type,
            value=value,
            description=description,
            severity=severity,
            source_id=source.id,
            is_active=is_active,
            last_checked_at=utcnow(),
        )
        db.add(threat)
        action = "threat.create"
    db.flush()
    _log(db, actor_id, action, threat.id, {"value": value, "type": indicator_type, "severity": severity})
    db.commit()
    db.refresh(threat)
    return threat_to_dict(threat)


def update_threat(
    db: Session,
    actor_id: str,
    threat_id: str,
    *,
    indicator_type: str,
    value: str,
    description: str = "",
    severity: str = "high",
    source_name: str = "local-threat-db",
    is_active: bool = True,
) -> dict:
    threat = db.get(KnownThreat, threat_id)
    if threat is None:
        raise ValidationError("threat record not found")
    if indicator_type not in {"domain", "url", "phone", "keyword"}:
        raise ValidationError("indicator_type must be domain, url, phone or keyword")
    value = (value or "").strip()[:255]
    if not value:
        raise ValidationError("value is required")
    if severity not in {"low", "medium", "high", "critical"}:
        raise ValidationError("invalid severity")

    source = db.scalar(select(ThreatSource).where(ThreatSource.name == source_name))
    if source is None:
        source = ThreatSource(name=source_name, kind="internal", notes="Created automatically")
        db.add(source)
        db.flush()

    threat.indicator_type = indicator_type
    threat.value = value
    threat.description = description
    threat.severity = severity
    threat.is_active = is_active
    threat.source_id = source.id
    threat.last_checked_at = utcnow()
    _log(db, actor_id, "threat.update", threat_id, {"value": value, "type": indicator_type, "severity": severity})
    db.commit()
    db.refresh(threat)
    return threat_to_dict(threat)


def delete_threat(db: Session, actor_id: str, threat_id: str) -> bool:
    threat = db.get(KnownThreat, threat_id)
    if threat is None:
        return False
    _log(db, actor_id, "threat.delete", threat_id, {"value": threat.value, "type": threat.indicator_type})
    db.delete(threat)
    db.commit()
    return True


def list_feedback(
    db: Session, *, status: str | None = None, limit: int = 50, offset: int = 0
) -> tuple[list[dict], int]:
    query = select(Feedback)
    if status:
        query = query.where(Feedback.status == status)
    total = int(db.scalar(select(func.count()).select_from(query.subquery())) or 0)
    rows = list(db.scalars(query.order_by(Feedback.created_at.desc()).limit(min(limit, 200)).offset(offset)).all())
    return [
        {
            "id": f.id,
            "scan_id": f.scan_id,
            "user_id": f.user_id,
            "rating": f.rating,
            "verdict_correct": f.verdict_correct,
            "comment": f.comment,
            "status": f.status,
            "created_at": f.created_at.isoformat() + "Z",
        }
        for f in rows
    ], total


def resolve_feedback(db: Session, actor_id: str, feedback_id: str, status: str) -> bool:
    if status not in {"new", "reviewed", "resolved", "rejected"}:
        raise ValidationError("invalid feedback status")
    feedback = db.get(Feedback, feedback_id)
    if feedback is None:
        return False
    feedback.status = status
    _log(db, actor_id, "feedback.update", feedback_id, {"status": status})
    db.commit()
    return True


def create_report(db: Session, *, user_id: str | None, kind: str, content: str, description: str = "") -> dict:
    if kind not in {"url", "sms", "email", "phone", "other"}:
        raise ValidationError("invalid report kind")
    if not content.strip():
        raise ValidationError("content is required")
    report = Report(user_id=user_id, kind=kind, content=content.strip()[:5000], description=description[:2000])
    db.add(report)
    db.commit()
    db.refresh(report)
    return {
        "id": report.id,
        "kind": report.kind,
        "status": report.status,
        "created_at": report.created_at.isoformat() + "Z",
    }


def list_reports(db: Session, *, status: str | None = None, limit: int = 50) -> list[dict]:
    query = select(Report)
    if status:
        query = query.where(Report.status == status)
    rows = list(db.scalars(query.order_by(Report.created_at.desc()).limit(min(limit, 200))).all())
    return [
        {
            "id": r.id,
            "user_id": r.user_id,
            "kind": r.kind,
            "content": r.content,
            "description": r.description,
            "status": r.status,
            "created_at": r.created_at.isoformat() + "Z",
        }
        for r in rows
    ]


def update_report_status(db: Session, actor_id: str, report_id: str, status: str) -> bool:
    if status not in {"open", "triaged", "resolved", "rejected"}:
        raise ValidationError("invalid report status")
    report = db.get(Report, report_id)
    if report is None:
        return False
    report.status = status
    if status in {"resolved", "rejected"}:
        report.resolved_at = utcnow()
    _log(db, actor_id, "report.update", report_id, {"status": status})
    db.commit()
    return True


def recent_admin_logs(db: Session, limit: int = 20) -> list[dict]:
    rows = db.scalars(select(AdminLog).order_by(AdminLog.created_at.desc()).limit(limit)).all()
    return [
        {
            "id": row.id,
            "actor_id": row.actor_id,
            "action": row.action,
            "target": row.target,
            "details": row.details,
            "created_at": row.created_at.isoformat() + "Z",
        }
        for row in rows
    ]
