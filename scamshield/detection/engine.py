"""Detection orchestration: preprocessing -> ML -> rules -> intel -> risk."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from ..config import settings
from ..security import ValidationError, sanitize_text
from . import explain
from .features import (
    BRAND_OFFICIAL_DOMAINS,
    BRANDS,
    FEATURE_ORDER,
    ParsedUrl,
    UrlFeatures,
    UrlParseError,
    extract_url_features,
    parse_url,
)
from .models import registry
from .risk import combine, explanation_sentences, recommendations
from .rules import NetworkObservation, intel_indicators, text_rules, url_rules
from .text_features import extract_text_features, highlight_phrases
from .types import SEVERITY_ORDER, Indicator

SUPPORTED_KINDS = ("url", "sms", "email")

ADDRESS_RE = re.compile(r"[<\s]?([\w.+-]+@([\w-]+(?:\.[\w-]+)+))")
DISPLAY_NAME_RE = re.compile(r"^\s*\"?([^<>\"]*?)\"?\s*<")
AUTH_FAIL_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(?:fail|softfail|permerror)\b", re.IGNORECASE)
HEADER_LINE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{1,40}):\s?(.*)$")
HEADER_NAMES = {
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "date",
    "reply-to",
    "return-path",
    "received",
    "received-spf",
    "authentication-results",
    "dkim-signature",
    "message-id",
    "mime-version",
    "content-type",
    "x-mailer",
    "x-originating-ip",
}


def parse_email_headers(text: str) -> tuple[dict[str, str], str]:
    """Split an optional header block from the body and unfold header values."""
    lines = text.splitlines()
    headers: dict[str, str] = {}
    last_name = ""
    index = 0
    for index, line in enumerate(lines[:80]):
        if not line.strip():
            if headers:
                index += 1
                break
            continue
        if line[:1] in (" ", "\t") and last_name:
            headers[last_name] = (headers[last_name] + " " + line.strip())[:1000]
            continue
        match = HEADER_LINE_RE.match(line)
        if not match:
            break
        name = match.group(1).lower()
        if name not in HEADER_NAMES:
            break
        headers[name] = match.group(2).strip()[:1000]
        last_name = name
    if not {"from", "subject", "reply-to", "authentication-results", "received-spf"} & set(headers):
        return {}, text
    return headers, "\n".join(lines[index:])


@dataclass(slots=True)
class AnalysisBundle:
    kind: str
    content: str
    label: str
    risk_score: int
    risk_level: str
    ml_probability: float
    model_version: str
    explanation: str
    recommendations: list[str]
    breakdown: dict
    indicators: list[Indicator] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "label": self.label,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "ml_probability": round(self.ml_probability, 4),
            "model_version": self.model_version,
            "explanation": self.explanation,
            "recommendations": self.recommendations,
            "breakdown": self.breakdown,
            "indicators": [ind.as_dict() for ind in self.indicators],
            "details": self.details,
        }


def _heuristic_probability(indicators: list[Indicator]) -> float:
    points = sum(ind.points for ind in indicators)
    return round(min(0.92, 1.0 - math.exp(-points / 26.0)), 4)


def _url_probability(features: UrlFeatures) -> tuple[float, str]:
    registry.load()
    model = registry.url
    if model is None:
        return 0.0, "heuristic"
    names = model.feature_names or FEATURE_ORDER
    row = [features.as_vector(names)]
    return model.probability(row), model.version


def _text_probability(text: str) -> tuple[float, str]:
    registry.load()
    model = registry.text
    if model is None:
        return 0.0, "heuristic"
    return model.probability([text]), model.version


def _merge_indicators(*groups: list[Indicator]) -> list[Indicator]:
    merged: dict[str, Indicator] = {}
    for group in groups:
        for indicator in group:
            key = indicator.code
            if key not in merged:
                merged[key] = indicator
            elif SEVERITY_ORDER.get(indicator.severity, 0) > SEVERITY_ORDER.get(merged[key].severity, 0):
                merged[key] = indicator
    return sorted(
        merged.values(),
        key=lambda i: (SEVERITY_ORDER.get(i.severity, 0), i.points),
        reverse=True,
    )


def _parsed_summary(parsed: ParsedUrl) -> dict:
    return {
        "normalized_url": parsed.normalized,
        "scheme": parsed.scheme,
        "host": parsed.host,
        "registrable_domain": parsed.registrable_domain,
        "tld": parsed.tld,
        "path": parsed.path,
        "subdomain_count": parsed.subdomain_count,
        "port": parsed.port,
        "uses_https": parsed.scheme == "https",
    }


def analyse_url(db: Session | None, raw_url: str, *, network_enabled: bool | None = None) -> AnalysisBundle:
    cleaned = sanitize_text(raw_url, max_chars=4096, field="URL")
    try:
        features = extract_url_features(cleaned)
    except UrlParseError as exc:
        raise ValidationError(str(exc)) from exc

    parsed = features.parsed
    ml_prob, model_version = _url_probability(features)

    network: NetworkObservation | None = None
    do_network = settings.dns_lookup_enabled if network_enabled is None else network_enabled
    if do_network:
        try:
            from ..intel.safe_fetch import inspect_url

            network = inspect_url(cleaned)
        except Exception as exc:  # never fail a scan because inspection failed
            network = NetworkObservation(hostname=parsed.host, error=str(exc))

    indicators = list(url_rules(features, network))

    intel_hits = []
    intel_meta: dict = {"sources_checked": [], "sources_failed": [], "duration_ms": 0}
    if db is not None:
        from ..intel.threat_intel import gather

        outcome = gather(db, urls=[cleaned, parsed.normalized], domains=[parsed.host, parsed.registrable_domain])
        intel_hits = outcome.hits
        intel_meta = {
            "sources_checked": outcome.sources_checked,
            "sources_failed": outcome.sources_failed,
            "duration_ms": outcome.duration_ms,
        }
        indicators.extend(intel_indicators(intel_hits))

    indicators = _merge_indicators(indicators)
    if ml_prob == 0.0 and model_version == "heuristic":
        ml_prob = _heuristic_probability(indicators)

    assessment = combine(ml_prob, indicators, len(intel_hits))
    assessment.recommendations = recommendations(
        indicators, kind="url", intel_count=len(intel_hits), score=assessment.score
    )

    contributions = []
    if registry.url is not None:
        contributions = explain.feature_contributions(
            registry.url.pipeline, features.values, registry.url.feature_names or FEATURE_ORDER
        )

    details = {
        "url": _parsed_summary(parsed),
        "features": {k: round(v, 4) for k, v in features.values.items()},
        "feature_contributions": contributions,
        "network": {
            "hostname": network.hostname if network else "",
            "resolves": network.resolves if network else None,
            "resolved_ips": list(network.resolved_ips) if network else [],
            "blocked_reason": network.blocked_reason if network else "",
            "http_status": network.http_status if network else None,
            "final_url": network.final_url if network else "",
            "redirects": list(network.redirect_chain) if network else [],
            "title": network.title if network else "",
            "tls_valid": network.tls_valid if network else None,
            "fetch_enabled": settings.allow_live_url_fetch,
            "error": network.error if network else "",
        },
        "intel": intel_meta,
        "intel_hits": [
            {
                "type": h.indicator_type,
                "value": h.value,
                "source": h.source,
                "description": h.description,
                "severity": h.severity,
                "last_checked": h.last_checked,
            }
            for h in intel_hits
        ],
    }

    return AnalysisBundle(
        kind="url",
        content=cleaned,
        label=assessment.label,
        risk_score=assessment.score,
        risk_level=assessment.level,
        ml_probability=ml_prob,
        model_version=model_version,
        explanation=explanation_sentences(indicators, assessment.score, assessment.level),
        recommendations=assessment.recommendations,
        breakdown=assessment.breakdown,
        indicators=indicators,
        details=details,
    )


def analyse_text(db: Session | None, kind: str, raw_text: str) -> AnalysisBundle:
    if kind not in ("sms", "email"):
        raise ValidationError("kind must be 'sms' or 'email'")
    cleaned = sanitize_text(raw_text, field="message")
    header_indicators: list[Indicator] = []
    header_details: dict = {}
    if kind == "email":
        header_indicators, header_details = _apply_email_header_checks(cleaned)
    features = extract_text_features(cleaned)
    ml_prob, model_version = _text_probability(cleaned)
    indicators = list(text_rules(features, kind=kind)) + header_indicators

    link_indicators: list[Indicator] = []
    link_details: list[dict] = []
    urls = features.urls[:5]
    for url in urls[:3]:
        try:
            url_features = extract_url_features(url)
        except UrlParseError:
            continue
        for indicator in url_rules(url_features):
            link_indicators.append(
                Indicator(
                    code=f"lnk_{indicator.code}",
                    title=f"Linked URL: {indicator.title}",
                    category=indicator.category,
                    severity=indicator.severity,
                    explanation=indicator.explanation,
                    evidence=indicator.evidence or url,
                    source="link-analysis",
                )
            )
        link_details.append(_parsed_summary(url_features.parsed))

    intel_hits = []
    intel_meta: dict = {"sources_checked": [], "sources_failed": [], "duration_ms": 0}
    if db is not None:
        from ..intel.threat_intel import gather

        domains = []
        for url in urls:
            try:
                domains.append(parse_url(url).host)
            except UrlParseError:
                continue
        outcome = gather(db, urls=urls, domains=domains, phones=features.phones)
        intel_hits = outcome.hits
        intel_meta = {
            "sources_checked": outcome.sources_checked,
            "sources_failed": outcome.sources_failed,
            "duration_ms": outcome.duration_ms,
        }
        indicators.extend(intel_indicators(intel_hits))

    # A malicious link inside an otherwise mild message must dominate the score.
    if link_indicators:
        worst_link = max(link_indicators, key=lambda i: SEVERITY_ORDER.get(i.severity, 0))
        if SEVERITY_ORDER.get(worst_link.severity, 0) >= SEVERITY_ORDER["high"]:
            ml_prob = max(ml_prob, 0.75)
    indicators = _merge_indicators(indicators, link_indicators)

    if ml_prob == 0.0 and model_version == "heuristic":
        ml_prob = _heuristic_probability(indicators)

    assessment = combine(ml_prob, indicators, len(intel_hits))
    assessment.recommendations = recommendations(
        indicators, kind=kind, intel_count=len(intel_hits), score=assessment.score
    )

    contributions = []
    if registry.text is not None:
        contributions = explain.text_contributions(registry.text.pipeline, cleaned)

    details = {
        "text_stats": {
            "characters": features.chars,
            "words": features.words,
            "exclamations": features.exclamations,
            "caps_ratio": round(features.caps_ratio, 3),
            "url_count": features.url_count,
            "phone_count": features.phone_count,
            "money_mentions": features.money_count,
            "categories": sorted(features.categories),
        },
        "highlighted": highlight_phrases(cleaned),
        "extracted_urls": urls,
        "linked_urls": link_details,
        "text_contributions": contributions,
        "email_headers": header_details,
        "intel": intel_meta,
        "intel_hits": [
            {
                "type": h.indicator_type,
                "value": h.value,
                "source": h.source,
                "description": h.description,
                "severity": h.severity,
                "last_checked": h.last_checked,
            }
            for h in intel_hits
        ],
    }

    return AnalysisBundle(
        kind=kind,
        content=cleaned,
        label=assessment.label,
        risk_score=assessment.score,
        risk_level=assessment.level,
        ml_probability=ml_prob,
        model_version=model_version,
        explanation=explanation_sentences(indicators, assessment.score, assessment.level),
        recommendations=assessment.recommendations,
        breakdown=assessment.breakdown,
        indicators=indicators,
        details=details,
    )


def analyse(db: Session | None, kind: str, content: str, *, network_enabled: bool | None = None) -> AnalysisBundle:
    if kind == "url":
        return analyse_url(db, content, network_enabled=network_enabled)
    if kind in ("sms", "email"):
        return analyse_text(db, kind, content)
    raise ValidationError(f"unsupported scan kind '{kind}'")


def _apply_email_header_checks(text: str) -> tuple[list[Indicator], dict]:
    """Parse a visible RFC-822 style header block and flag sender spoofing.

    The UI and API accept the header block copied from an email client, so the
    checks here are deliberately conservative: we only score a header when the
    value is unambiguous (for example a Reply-To on a different registered
    domain, or an explicit ``spf=fail`` in Authentication-Results).
    """
    headers, _body = parse_email_headers(text)
    if not headers:
        return [], {}

    indicators: list[Indicator] = []

    def domain_of(value: str) -> str:
        addresses = ADDRESS_RE.findall(value or "")
        return addresses[0][1].lower() if addresses else ""

    from_header = headers.get("from", "")
    reply_to = headers.get("reply-to", "")
    return_path = headers.get("return-path", "")
    auth = headers.get("authentication-results", "") + " " + headers.get("received-spf", "")

    from_domain = domain_of(from_header)
    reply_domain = domain_of(reply_to)
    return_domain = domain_of(return_path)

    display_match = DISPLAY_NAME_RE.search(from_header)
    if display_match:
        display = display_match.group(1)
        shown = ADDRESS_RE.search(display)
        if shown and from_domain and shown.group(1).lower() != from_domain:
            indicators.append(
                Indicator(
                    code="email_display_name_spoof",
                    title="Display name hides a different sender address",
                    category="impersonation",
                    severity="high",
                    explanation=(
                        "The friendly name contains an email address that does not match the real "
                        "sender address. Some mail clients show only the friendly name, so the "
                        "message appears to come from someone else."
                    ),
                    evidence=f"{display} <{from_header[:120]}>",
                    source="email-header",
                )
            )
        lowered = display.lower()
        for brand in BRANDS:
            official = BRAND_OFFICIAL_DOMAINS.get(brand, ())
            if (
                brand in lowered
                and from_domain
                and not any(from_domain == d or from_domain.endswith("." + d) for d in official)
            ):
                indicators.append(
                    Indicator(
                        code="email_brand_sender_mismatch",
                        title=f"Sender claims to be {brand.title()} from an unofficial domain",
                        category="impersonation",
                        severity="critical",
                        explanation=(
                            "The display name uses a well-known brand, but the address is not on the "
                            "brand's official domain. This is a strong phishing signal."
                        ),
                        evidence=f"{display[:80]} <{from_header[:120]}>",
                        source="email-header",
                    )
                )
                break

    if reply_domain and from_domain and reply_domain != from_domain:
        indicators.append(
            Indicator(
                code="email_reply_to_mismatch",
                title="Reply-To points to a different domain",
                category="social_engineering",
                severity="high",
                explanation=(
                    "Replies would go to a domain unrelated to the sender. Legitimate businesses "
                    "sometimes route replies elsewhere, but combined with other signals this is a "
                    "common way to move a conversation onto attacker-controlled mail."
                ),
                evidence=f"From: {from_domain or 'unknown'} → Reply-To: {reply_domain}",
                source="email-header",
            )
        )

    if return_domain and from_domain and return_domain != from_domain and return_domain != reply_domain:
        indicators.append(
            Indicator(
                code="email_return_path_mismatch",
                title="Return-Path differs from the sender domain",
                category="social_engineering",
                severity="medium",
                explanation=(
                    "The envelope sender (Return-Path) does not match the visible From domain. "
                    "Mismatches are normal for some bulk senders but are also used to dodge "
                    "domain-based authentication checks."
                ),
                evidence=f"From: {from_domain} → Return-Path: {return_domain}",
                source="email-header",
            )
        )

    auth_failures = sorted({m.group(1).upper() for m in AUTH_FAIL_RE.finditer(auth)})
    if auth_failures:
        indicators.append(
            Indicator(
                code="email_auth_failure",
                title="Email authentication failed",
                category="impersonation",
                severity="high",
                explanation=(
                    "The message headers report a failed SPF, DKIM or DMARC check. That means the "
                    "sending server was not authorised for the domain it claims to use. Treat the "
                    "sender as unverified."
                ),
                evidence=", ".join(f"{name}=fail" for name in auth_failures),
                source="email-header",
            )
        )

    details = {
        "from": from_header[:300],
        "from_domain": from_domain,
        "reply_to": reply_to[:300],
        "reply_to_domain": reply_domain,
        "return_path": return_path[:300],
        "return_path_domain": return_domain,
        "auth_failures": auth_failures,
        "header_names": sorted(headers),
    }
    return indicators, details


def domain_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""
