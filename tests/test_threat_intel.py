"""Local threat-intelligence lookup tests."""

from __future__ import annotations

from scamshield.intel.threat_intel import (
    _candidate_domains,
    _virustotal_lookup,
    gather,
    local_lookup,
    normalise_phone,
    record_check,
)
from scamshield.models import KnownThreat, ThreatSource, utcnow


def _add_threat(
    db, indicator_type: str, value: str, severity: str = "high", source_id: str | None = None, active: bool = True
):
    threat = KnownThreat(
        indicator_type=indicator_type,
        value=value,
        description="Test indicator",
        severity=severity,
        source_id=source_id,
        is_active=active,
        last_checked_at=utcnow(),
    )
    db.add(threat)
    db.commit()
    db.refresh(threat)
    return threat


def test_normalise_phone_and_candidates() -> None:
    assert normalise_phone("+91 98765 43210") == "9876543210"
    assert normalise_phone("12345") == "12345"
    assert normalise_phone("") == ""
    assert _candidate_domains("login.evil.example") == ["login.evil.example", "evil.example"]
    assert _candidate_domains("www.evil.example") == ["www.evil.example", "evil.example"]
    assert _candidate_domains("") == []


def test_local_lookup_matches_urls_domains_and_phones(db) -> None:
    url = _add_threat(db, "url", "http://bad.example/login", "critical")
    domain = _add_threat(db, "domain", "evil.example", "high")
    phone = _add_threat(db, "phone", "+91 90000 00000", "high")
    inactive = _add_threat(db, "domain", "disabled.example", "critical", active=False)
    try:
        hits = local_lookup(
            db,
            urls=["http://bad.example/login"],
            domains=["login.evil.example"],
            phones=["+91 90000 00000"],
        )
        references = {hit.reference for hit in hits}
        assert url.id in references
        assert domain.id in references
        assert phone.id in references
        assert inactive.id not in references

        wrong = local_lookup(db, urls=["http://other.example"], domains=["other.example"], phones=["+91 11111 11111"])
        assert wrong == []
    finally:
        for row in (url, domain, phone, inactive):
            db.delete(row)
        db.commit()


def test_gather_deduplicates_and_checks_local_source(db) -> None:
    source = ThreatSource(name="test-feed", kind="internal")
    db.add(source)
    db.flush()
    threat = _add_threat(db, "domain", "feed.example", "critical", source_id=source.id)
    try:
        outcome = gather(db, urls=["https://feed.example/x"], domains=["feed.example", "feed.example"])
        assert "local-threat-db" in outcome.sources_checked
        assert outcome.duration_ms >= 0
        feed_hits = [hit for hit in outcome.hits if hit.value.lower() == "feed.example"]
        assert feed_hits
        assert feed_hits[0].source == "test-feed"

        record_check(db, ["test-feed"])
        db.commit()
        assert db.get(ThreatSource, source.id).last_checked_at is not None
    finally:
        db.delete(threat)
        db.delete(source)
        db.commit()


def test_virustotal_lookup_is_opt_in() -> None:
    # No API key is configured in the test environment, so no network call is made.
    assert _virustotal_lookup("https://example.com", 0.1) is None
