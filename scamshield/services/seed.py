"""Idempotent seeding of reference data and an optional demo workspace."""

from __future__ import annotations

import os
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import (
    Bookmark,
    Feedback,
    KnownThreat,
    ThreatSource,
    User,
    utcnow,
)
from .auth_service import create_user
from .awareness_service import ARTICLES
from .scan_service import run_scan

THREAT_SOURCES: list[dict] = [
    {
        "name": "local-threat-db",
        "kind": "internal",
        "notes": "Curated indicators maintained by ScamShield administrators.",
    },
    {
        "name": "community-reports",
        "kind": "community",
        "notes": "Indicators promoted from user-submitted reports after review.",
    },
    {
        "name": "URLhaus",
        "kind": "external",
        "base_url": "https://urlhaus.abuse.ch/",
        "notes": "Optional malware URL feed. Enabled with SCAMSHIELD_EXTERNAL_INTEL + SCAMSHIELD_URLHAUS.",
    },
    {
        "name": "VirusTotal",
        "kind": "external",
        "base_url": "https://www.virustotal.com/",
        "notes": "Optional multi-engine URL reputation. Requires VIRUSTOTAL_API_KEY.",
    },
]

DEMO_THREATS: list[dict] = [
    {
        "indicator_type": "domain",
        "value": "paypal-secure-verify.top",
        "description": "Demonstration record: credential-phishing page imitating PayPal.",
        "severity": "critical",
        "source": "local-threat-db",
    },
    {
        "indicator_type": "domain",
        "value": "amazon-login-verify.xyz",
        "description": "Demonstration record: fake Amazon sign-in page used in SMS campaigns.",
        "severity": "critical",
        "source": "local-threat-db",
    },
    {
        "indicator_type": "domain",
        "value": "sbi-kyc-update.online",
        "description": "Demonstration record: KYC-update phishing targeting bank customers.",
        "severity": "high",
        "source": "community-reports",
    },
    {
        "indicator_type": "domain",
        "value": "secure-login-portal.000webhostapp.com",
        "description": "Demonstration record: throwaway hosting used for a fake login portal.",
        "severity": "high",
        "source": "community-reports",
    },
    {
        "indicator_type": "url",
        "value": "http://paypal-secure-verify.top/login",
        "description": "Demonstration record: exact phishing URL seen in messages.",
        "severity": "critical",
        "source": "local-threat-db",
    },
    {
        "indicator_type": "phone",
        "value": "+91 1800 000 0000",
        "description": "Demonstration record: fake bank support callback number.",
        "severity": "high",
        "source": "community-reports",
    },
    {
        "indicator_type": "keyword",
        "value": "refundable registration fee",
        "description": "Demonstration record: phrase used in fake job offer campaigns.",
        "severity": "medium",
        "source": "community-reports",
    },
]

DEMO_SCANS: list[tuple[str, str, int]] = [
    ("url", "http://paypal-secure-verify.top/login", 0),
    ("url", "https://www.amazon.in/gp/help/customer/display.html", 2),
    (
        "sms",
        "URGENT: Your SBI account will be suspended in 24 hours. Verify your KYC now: http://sbi-kyc-update.online/verify",
        3,
    ),
    ("sms", "Your OTP for HDFC Bank login is 483920. Do not share this code with anyone. Valid for 10 minutes.", 5),
    (
        "email",
        "Subject: Invoice INV-88213 overdue - immediate payment required\n\nHello,\n\nInvoice INV-88213 for Rs.42,500 is overdue. "
        "Pay now using the link below to avoid legal action.\n\nhttp://billing-settlement.top/pay",
        7,
    ),
    (
        "sms",
        "Hi, I am from Amazon HR. You are shortlisted for a work from home job earning Rs.3000 per day. "
        "Pay the refundable registration fee and send your resume on WhatsApp.",
        9,
    ),
    ("url", "https://github.com/openai/openai-python", 11),
    (
        "sms",
        "Your order A123456 from Amazon has been shipped and will arrive on 12 March. Track it in the Amazon app.",
        12,
    ),
]


def seed_reference_data(db: Session) -> None:
    for source in THREAT_SOURCES:
        existing = db.scalar(select(ThreatSource).where(ThreatSource.name == source["name"]))
        if existing is None:
            db.add(ThreatSource(**source))
    db.commit()

    sources = {s.name: s for s in db.scalars(select(ThreatSource)).all()}
    for record in DEMO_THREATS:
        existing = db.scalar(
            select(KnownThreat).where(
                KnownThreat.indicator_type == record["indicator_type"],
                func.lower(KnownThreat.value) == record["value"].lower(),
            )
        )
        if existing is not None:
            continue
        source = sources.get(record["source"])
        db.add(
            KnownThreat(
                indicator_type=record["indicator_type"],
                value=record["value"],
                description=record["description"],
                severity=record["severity"],
                source_id=source.id if source else None,
                last_checked_at=utcnow(),
            )
        )
    db.commit()

    from ..models import AwarenessArticle

    for article in ARTICLES:
        existing = db.scalar(select(AwarenessArticle).where(AwarenessArticle.slug == article["slug"]))
        if existing is None:
            db.add(AwarenessArticle(**article))
    db.commit()


def ensure_demo_users(db: Session) -> dict[str, User]:
    users: dict[str, User] = {}
    admin_password = os.getenv("SCAMSHIELD_ADMIN_PASSWORD", "Admin@12345")
    demo_password = os.getenv("SCAMSHIELD_DEMO_PASSWORD", "Demo@12345")

    admin = db.scalar(select(User).where(func.lower(User.email) == "admin@scamshield.ai"))
    if admin is None:
        admin = create_user(
            db,
            email="admin@scamshield.ai",
            password=admin_password,
            full_name="ScamShield Admin",
            role="admin",
            allow_role_escalation=True,
        )
    users["admin"] = admin

    demo = db.scalar(select(User).where(func.lower(User.email) == "demo@scamshield.ai"))
    if demo is None:
        demo = create_user(db, email="demo@scamshield.ai", password=demo_password, full_name="Demo Analyst")
    users["demo"] = demo
    return users


def seed_demo_scans(db: Session, user: User) -> int:
    existing = db.scalar(select(func.count()).select_from(Bookmark)) or 0  # touch table
    del existing
    created = 0
    for kind, content, days_ago in DEMO_SCANS:
        scan = run_scan(db, user_id=user.id, kind=kind, content=content, meta={"seed": "demo"}, network=False)
        stamp = utcnow() - timedelta(days=days_ago, hours=created)
        scan.created_at = stamp
        if scan.result is not None:
            scan.result.created_at = stamp
        db.commit()
        created += 1

    scans = list(
        db.scalars(select(type(scan)).where(type(scan).user_id == user.id).order_by(type(scan).created_at.desc())).all()
    )
    if scans:
        first = scans[0]
        db.add(Bookmark(user_id=user.id, scan_id=first.id))
        db.add(
            Feedback(
                scan_id=first.id,
                user_id=user.id,
                rating=5,
                verdict_correct=True,
                comment="Demo feedback: the explanation helped me avoid the link.",
            )
        )
        db.commit()
    return created


def seed_all(db: Session, *, with_demo: bool = True) -> dict:
    seed_reference_data(db)
    result: dict = {"users": 0, "demo_scans": 0}
    if with_demo and settings.is_development:
        users = ensure_demo_users(db)
        result["users"] = len(users)
        demo_has_scans = db.scalar(
            select(func.count()).select_from(Bookmark).where(Bookmark.user_id == users["demo"].id)
        )
        if not demo_has_scans:
            result["demo_scans"] = seed_demo_scans(db, users["demo"])
    return result
