"""Deterministic rule engine.

Rules are intentionally transparent: each rule maps a concrete, explainable
signal to an indicator with a severity.  The ML model contributes a probability;
rules contribute evidence a human can verify.
"""

from __future__ import annotations

from dataclasses import dataclass

from .features import BRAND_OFFICIAL_DOMAINS, UrlFeatures
from .text_features import TextFeatures
from .types import SEVERITY_ORDER, Indicator


@dataclass(slots=True)
class NetworkObservation:
    """Facts gathered by the sandboxed URL inspector (never outside it)."""

    hostname: str = ""
    resolves: bool | None = None
    resolved_ips: tuple[str, ...] = ()
    blocked_reason: str = ""
    http_status: int | None = None
    final_url: str = ""
    redirect_chain: tuple[str, ...] = ()
    title: str = ""
    tls_valid: bool | None = None
    error: str = ""


# ---------------------------------------------------------------------------
# URL rules
# ---------------------------------------------------------------------------


def url_rules(features: UrlFeatures, network: NetworkObservation | None = None) -> list[Indicator]:
    p = features.parsed
    v = features.values
    out: list[Indicator] = []

    def add(code: str, title: str, category: str, severity: str, explanation: str, evidence: str = "") -> None:
        out.append(Indicator(code, title, category, severity, explanation, evidence))

    if v["has_ip_address"]:
        add(
            "url_ip_literal",
            "Raw IP address instead of a domain name",
            "url_structure",
            "high",
            "Legitimate brands publish a domain name. A bare IP address is often used to dodge domain "
            "reputation systems and can be recycled quickly after takedowns.",
            p.host,
        )
    if v["has_punycode"]:
        add(
            "url_punycode",
            "Punycode / internationalised domain",
            "url_structure",
            "high",
            "Punycode can render look-alike characters that imitate a trusted brand (for example "
            "'xn--pypal-4ve.com' displaying as 'paypal.com'). Verify the domain through a bookmark or official app.",
            p.host,
        )
    if v["has_userinfo"]:
        add(
            "url_userinfo",
            "Credentials embedded in the link",
            "url_structure",
            "high",
            "The part before '@' is a username, not the destination. Attackers write "
            "'https://your-bank.com@evil.example' so the visible text looks trustworthy.",
            p.normalized[:160],
        )
    if v["brand_impersonation"]:
        brand = _matched_brands(p.host_no_www, p.path)
        label = ", ".join(brand) if brand else "a known brand"
        add(
            "url_brand_impersonation",
            f"Possible impersonation of {label}",
            "impersonation",
            "critical",
            "The brand name appears in a domain that is not the brand's official domain. This is the most common "
            "pattern in credential-phishing pages.",
            p.host,
        )
    if v["subdomain_count"] >= 3:
        add(
            "url_excess_subdomains",
            "Unusually deep subdomain chain",
            "url_structure",
            "medium",
            f"The host has {int(v['subdomain_count'])} subdomain labels. Long chains push the real registered "
            "domain out of view on small screens.",
            p.host,
        )
    if v["many_hyphens"]:
        add(
            "url_hyphenated_host",
            "Hyphen-stuffed hostname",
            "url_structure",
            "medium",
            "Hyphenated names such as 'secure-login-verify' are used to mimic brand wording and defeat naive "
            "typo checks.",
            p.host,
        )
    if v["suspicious_tld"]:
        add(
            "url_suspicious_tld",
            "Low-reputation top-level domain",
            "url_reputation",
            "high",
            f"'.{p.tld}' is a cheap or free TLD frequently abused for disposable phishing sites. "
            "This is a warning signal, not proof of fraud.",
            p.registrable_domain,
        )
    if v["is_shortener"]:
        add(
            "url_shortener",
            "Link shortener hides the destination",
            "obfuscation",
            "medium",
            "Shortened links hide where you will actually land. Expand the link using a trusted resolver "
            "before opening it.",
            p.registrable_domain,
        )
    if v["is_free_hosting"]:
        add(
            "url_free_hosting",
            "Free hosting / throwaway platform",
            "url_reputation",
            "medium",
            "Fraud kits are often hosted on free subdomain platforms because they are anonymous and quick to "
            "replace after abuse reports.",
            p.host,
        )
    if v["has_login_keyword"] or v["has_payment_keyword"] or v["has_verify_keyword"]:
        keywords = sorted(
            word
            for word in ("login", "signin", "verify", "secure", "account", "pay", "billing", "otp", "kyc")
            if word in f"{p.host_no_www}{p.path}{p.query}".lower()
        )
        add(
            "url_sensitive_action",
            "Page asks for a login, payment or verification",
            "credential_theft",
            "high",
            "Sensitive actions (sign-in, card details, identity verification) belong on the organisation's "
            "official domain. Confirm the address before entering anything.",
            ", ".join(keywords[:6]),
        )
    if v["suspicious_keyword_count"] >= 2:
        add(
            "url_keyword_stuffing",
            "Multiple bait keywords in the URL",
            "social_engineering",
            "medium",
            "The link combines several attention-grabbing words (reward, urgent, verify, account). "
            "Keyword stuffing is a common phishing pattern.",
            f"{int(v['suspicious_keyword_count'])} keyword matches",
        )
    if not v["uses_https"]:
        add(
            "url_no_tls",
            "Connection is not encrypted",
            "transport",
            "medium",
            "Without HTTPS anything you type can be read or modified in transit. Never submit credentials over a "
            "plain HTTP page.",
            p.scheme.upper(),
        )
    if v["dangerous_extension"]:
        add(
            "url_dangerous_extension",
            "Link points to a downloadable file",
            "malware",
            "high",
            "Executable or archive payloads delivered by link are a primary malware distribution route.",
            p.path.rsplit("/", 1)[-1] or p.path,
        )
    if v["query_contains_url"]:
        add(
            "url_redirect_parameter",
            "Redirect parameter can point anywhere",
            "obfuscation",
            "medium",
            "Open redirect parameters are abused so a trusted-looking link forwards you to an attacker page.",
            p.query[:160],
        )
    if v["nonstandard_port"]:
        add(
            "url_nonstandard_port",
            "Unusual network port",
            "url_structure",
            "medium",
            f"The link uses port {p.port}, which is not standard for web traffic.",
            f"port {p.port}",
        )
    if v["has_hex_encoding"]:
        add(
            "url_percent_encoding",
            "Heavy percent-encoding",
            "obfuscation",
            "medium",
            "Encoded characters hide the real path from quick visual inspection.",
            p.normalized[:160],
        )
    if v["long_url"]:
        add(
            "url_long",
            "Unusually long URL",
            "url_structure",
            "low",
            "Very long URLs are used to bury the real destination and evade filters.",
            f"{int(v['url_length'])} characters",
        )
    if v["host_entropy"] >= 3.7 and v["host_length"] >= 12:
        add(
            "url_random_host",
            "Random-looking hostname",
            "url_structure",
            "low",
            "High character entropy often indicates an auto-generated or algorithmically rotated domain.",
            f"entropy {v['host_entropy']:.2f}",
        )
    if v["digit_ratio_host"] >= 0.25 and v["host_length"] >= 8:
        add(
            "url_digit_heavy_host",
            "Digit-heavy hostname",
            "url_structure",
            "low",
            "Number-heavy hosts are typical of disposable campaign domains.",
            p.host,
        )

    # --- network observations from the sandboxed inspector ----------------
    if network:
        if network.resolves is False and not network.blocked_reason:
            add(
                "url_dns_failure",
                "Domain does not resolve",
                "transport",
                "medium",
                "The domain did not resolve during inspection. Sites that appear and disappear quickly are "
                "common in short-lived scam campaigns.",
                network.hostname,
            )
        if network.blocked_reason:
            add(
                "url_ssrf_blocked",
                "Destination resolves to a non-public address",
                "infrastructure",
                "critical",
                "The hostname points at a private, loopback or reserved network. Public websites must not do "
                "this; it can indicate an attempt to reach internal services.",
                network.blocked_reason,
            )
        if len(network.redirect_chain) >= 2:
            add(
                "url_redirect_chain",
                "Multiple redirects before the final page",
                "obfuscation",
                "medium",
                "Redirect chains are used to launder a bad destination through clean-looking intermediaries.",
                " -> ".join(network.redirect_chain[:4])[:300],
            )
        if network.tls_valid is False:
            add(
                "url_tls_invalid",
                "Invalid TLS certificate",
                "transport",
                "high",
                "A certificate that fails validation means the connection cannot be trusted even if the padlock "
                "appears in some browsers.",
                network.final_url or network.hostname,
            )

    return _dedupe(out)


def _matched_brands(host: str, path: str) -> list[str]:
    from .features import BRANDS

    found: list[str] = []
    haystack = f"{host}{path}".lower()
    for brand in BRANDS:
        official = BRAND_OFFICIAL_DOMAINS.get(brand, ())
        if host in official or any(host.endswith("." + d) for d in official):
            continue
        if brand in haystack:
            found.append(brand.title())
    return sorted(set(found))


# ---------------------------------------------------------------------------
# Text rules
# ---------------------------------------------------------------------------


def text_rules(features: TextFeatures, kind: str = "sms") -> list[Indicator]:
    out: list[Indicator] = []
    for hit in features.hits:
        out.append(
            Indicator(
                code=hit.code,
                title=hit.label,
                category=hit.category,
                severity=hit.severity,
                explanation=hit.explanation,
                evidence=", ".join(f"'{m}'" for m in hit.matches[:4]),
                weight=hit.weight,
            )
        )

    if features.url_count and kind == "sms":
        out.append(
            Indicator(
                "txt_contains_link",
                "Message contains a link",
                "suspicious_link",
                "medium",
                "Links in unexpected SMS are the delivery mechanism for most mobile phishing. Open the "
                "organisation's app or type the official address yourself instead of tapping the link.",
                f"{features.url_count} link(s) detected",
            )
        )
    if features.exclamations >= 3 or features.caps_ratio >= 0.4:
        out.append(
            Indicator(
                "txt_high_pressure_formatting",
                "High-pressure formatting",
                "urgency",
                "low",
                "Excessive capitals and exclamation marks are used to trigger a fast, emotional response "
                "instead of careful checking.",
                f"{features.exclamations} exclamation marks, {features.caps_ratio:.0%} capitals",
            )
        )
    if features.money_count >= 2:
        out.append(
            Indicator(
                "txt_multiple_amounts",
                "Multiple money amounts quoted",
                "payment_fraud",
                "low",
                "Several amounts in one message are typical of fee-based scams (processing, customs, registration).",
                f"{features.money_count} amounts",
            )
        )
    if kind == "email" and features.phone_count >= 2:
        out.append(
            Indicator(
                "txt_multiple_phones",
                "Multiple phone numbers in the body",
                "social_engineering",
                "low",
                "Scam campaigns rotate callback numbers to keep one step ahead of blocklists.",
                ", ".join(features.phones),
            )
        )
    return _dedupe(out)


def _dedupe(items: list[Indicator]) -> list[Indicator]:
    seen: set[str] = set()
    result: list[Indicator] = []
    for item in items:
        if item.code in seen:
            continue
        seen.add(item.code)
        result.append(item)
    return result


def intel_indicators(hits: list) -> list[Indicator]:
    """Collapse intelligence hits into one indicator per source.

    A single phishing URL will usually match both the exact-URL and the domain
    record; presenting that as one evidence row keeps reports readable.
    """
    grouped: dict[str, list] = {}
    for hit in hits:
        grouped.setdefault(hit.source, []).append(hit)

    out: list[Indicator] = []
    for source, source_hits in grouped.items():
        worst = max(source_hits, key=lambda h: SEVERITY_ORDER.get(h.severity, 0))
        evidence = "; ".join(f"{h.indicator_type}: {h.value}" for h in source_hits[:5])
        descriptions = " ".join(dict.fromkeys(h.description for h in source_hits[:2]))
        out.append(
            Indicator(
                code=f"intel_{source.lower().replace(' ', '_')}",
                title=f"Known threat match ({source})",
                category="threat_intelligence",
                severity=worst.severity,
                explanation=descriptions,
                evidence=evidence,
                source=source,
                weight=15.0,
            )
        )
    return out
