"""Threat-intelligence aggregation (local records + optional external APIs)."""

from __future__ import annotations

import base64
import re
import time
from dataclasses import dataclass

import requests
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..detection.types import IntelHit
from ..models import KnownThreat, ThreatSource, utcnow


@dataclass(slots=True)
class IntelOutcome:
    hits: list[IntelHit]
    sources_checked: list[str]
    sources_failed: list[str]
    duration_ms: int


def normalise_phone(value: str) -> str:
    digits = re.sub(r"\D", "", value or "")
    return digits[-10:] if len(digits) > 10 else digits


def _candidate_domains(domain: str) -> list[str]:
    domain = (domain or "").lower().strip(".")
    if not domain:
        return []
    out = [domain]
    if domain.startswith("www."):
        out.append(domain[4:])
    parts = domain.split(".")
    for i in range(1, max(len(parts) - 1, 1)):
        out.append(".".join(parts[i:]))
    return list(dict.fromkeys(out))


def local_lookup(
    db: Session, *, urls: list[str] = (), domains: list[str] = (), phones: list[str] = ()
) -> list[IntelHit]:
    hits: list[IntelHit] = []
    sources = {s.id: s for s in db.scalars(select(ThreatSource)).all()}

    def emit(threat: KnownThreat) -> None:
        source = sources.get(threat.source_id) if threat.source_id else None
        hits.append(
            IntelHit(
                indicator_type=threat.indicator_type,
                value=threat.value,
                source=source.name if source else "local-threat-db",
                description=threat.description or "Matched a known malicious indicator in the local threat database.",
                severity=threat.severity,
                reference=threat.id,
                last_checked=(threat.last_checked_at or threat.created_at).isoformat() + "Z",
            )
        )

    if urls:
        wanted = [u.lower() for u in urls]
        for threat in db.scalars(
            select(KnownThreat).where(KnownThreat.is_active.is_(True), KnownThreat.indicator_type == "url")
        ).all():
            if threat.value.lower() in wanted:
                emit(threat)

    all_domains: list[str] = []
    for domain in domains:
        all_domains.extend(_candidate_domains(domain))
    all_domains = list(dict.fromkeys(all_domains))
    if all_domains:
        for threat in db.scalars(
            select(KnownThreat).where(KnownThreat.is_active.is_(True), KnownThreat.indicator_type == "domain")
        ).all():
            if threat.value.lower() in all_domains:
                emit(threat)

    if phones:
        wanted_phones = {normalise_phone(p) for p in phones if normalise_phone(p)}
        if wanted_phones:
            for threat in db.scalars(
                select(KnownThreat).where(KnownThreat.is_active.is_(True), KnownThreat.indicator_type == "phone")
            ).all():
                if normalise_phone(threat.value) in wanted_phones:
                    emit(threat)

    return hits


def _urlhaus_lookup(domain: str, timeout: float) -> IntelHit | None:
    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": domain},
            timeout=timeout,
            headers={"User-Agent": settings.user_agent},
        )
        if response.status_code != 200:
            return None
        payload = response.json()
        if payload.get("query_status") != "ok":
            return None
        urls = payload.get("urls") or []
        if not urls:
            return None
        online = [u for u in urls if u.get("url_status") == "online"]
        return IntelHit(
            indicator_type="domain",
            value=domain,
            source="URLhaus",
            description=(
                f"URLhaus lists this host with {len(urls)} malware URL(s), "
                f"{len(online)} currently online. Do not visit it."
            ),
            severity="critical",
            reference="https://urlhaus.abuse.ch/",
            last_checked=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
    except Exception:
        return None


def _virustotal_lookup(url: str, timeout: float) -> IntelHit | None:
    if not settings.virustotal_api_key:
        return None
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": settings.virustotal_api_key, "User-Agent": settings.user_agent},
            timeout=timeout,
        )
        if response.status_code != 200:
            return None
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        if malicious + suspicious == 0:
            return None
        return IntelHit(
            indicator_type="url",
            value=url,
            source="VirusTotal",
            description=(
                f"VirusTotal reports {malicious} malicious and {suspicious} suspicious engine verdicts for this URL."
            ),
            severity="critical" if malicious >= 3 else "high",
            reference="https://www.virustotal.com/",
            last_checked=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
    except Exception:
        return None


def gather(
    db: Session,
    *,
    urls: list[str] | tuple[str, ...] = (),
    domains: list[str] | tuple[str, ...] = (),
    phones: list[str] | tuple[str, ...] = (),
) -> IntelOutcome:
    started = time.perf_counter()
    hits: list[IntelHit] = []
    checked: list[str] = []
    failed: list[str] = []

    try:
        hits.extend(local_lookup(db, urls=list(urls), domains=list(domains), phones=list(phones)))
        checked.append("local-threat-db")
    except Exception:
        failed.append("local-threat-db")

    unique_domains = list(dict.fromkeys(d for d in domains if d))
    primary_domain = unique_domains[0] if unique_domains else ""

    if settings.enable_external_intel:
        if settings.urlhaus_enabled and primary_domain:
            hit = _urlhaus_lookup(primary_domain, settings.intel_timeout)
            checked.append("URLhaus")
            if hit:
                hits.append(hit)
        if settings.virustotal_api_key and urls:
            for url in list(urls)[:2]:
                hit = _virustotal_lookup(url, settings.intel_timeout)
                if hit:
                    hits.append(hit)
            checked.append("VirusTotal")

    # de-duplicate by (type, value, source)
    seen: set[tuple[str, str, str]] = set()
    deduped: list[IntelHit] = []
    for hit in hits:
        key = (hit.indicator_type, hit.value.lower(), hit.source)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(hit)

    return IntelOutcome(
        hits=deduped,
        sources_checked=checked,
        sources_failed=failed,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )


def record_check(db: Session, source_names: list[str]) -> None:
    now = utcnow()
    for source in db.scalars(select(ThreatSource).where(ThreatSource.name.in_(source_names))).all():
        source.last_checked_at = now
