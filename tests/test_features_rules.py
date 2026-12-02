"""Tests for lexical URL features, text features and the deterministic rules."""

from __future__ import annotations

import pytest

from scamshield.detection.features import (
    UrlParseError,
    extract_url_features,
    parse_url,
    registrable_domain,
    shannon_entropy,
)
from scamshield.detection.rules import (
    NetworkObservation,
    intel_indicators,
    text_rules,
    url_rules,
)
from scamshield.detection.text_features import (
    extract_text_features,
    extract_urls,
    highlight_phrases,
    normalize_message_text,
)
from scamshield.detection.types import IntelHit


def codes(indicators) -> set[str]:
    return {indicator.code for indicator in indicators}


def test_parse_url_adds_scheme() -> None:
    parsed = parse_url("paypal.com/login")
    assert parsed.scheme == "http"
    assert parsed.host == "paypal.com"
    assert parsed.registrable_domain == "paypal.com"


def test_parse_url_lowercases_and_strips_www() -> None:
    parsed = parse_url("https://WWW.Example.COM/Path")
    assert parsed.host == "www.example.com"
    assert parsed.host_no_www == "example.com"
    assert parsed.normalized.startswith("https://www.example.com")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "https://exa mple.com",
        "javascript:alert(1)",
        "http://localhost",
        "http://example.com:99999/",
    ],
)
def test_parse_url_rejects_unusable_values(value: str) -> None:
    with pytest.raises(UrlParseError):
        parse_url(value)


def test_parse_url_handles_ip_literal_and_multipart_suffix() -> None:
    parsed = parse_url("http://192.168.0.10:8080/login")
    assert parsed.is_ip_host
    assert parsed.port == 8080
    assert registrable_domain("shop.onlinesbi.co.in") == "onlinesbi.co.in"
    assert registrable_domain("a.b.example.com") == "example.com"
    assert registrable_domain("8.8.8.8") == "8.8.8.8"


def test_shannon_entropy() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0


def test_features_for_phishing_url() -> None:
    features = extract_url_features("http://paypal-secure-verify.top/login?next=https://ok.example")
    values = features.values
    assert values["brand_impersonation"] == 1.0
    assert values["suspicious_tld"] == 1.0
    assert values["has_login_keyword"] == 1.0
    assert values["uses_https"] == 0.0
    assert values["many_hyphens"] == 1.0
    assert values["suspicious_keyword_count"] >= 2
    assert values["query_contains_url"] == 1.0
    assert features.as_vector(list(values)) == list(values.values())


def test_features_for_official_url() -> None:
    features = extract_url_features("https://www.paypal.com/signin")
    assert features.values["brand_impersonation"] == 0.0
    assert features.values["uses_https"] == 1.0
    assert features.values["suspicious_tld"] == 0.0


def test_features_shortener_free_hosting_and_payloads() -> None:
    assert extract_url_features("https://bit.ly/abc").values["is_shortener"] == 1.0
    assert extract_url_features("https://evil.000webhostapp.com/x").values["is_free_hosting"] == 1.0
    assert extract_url_features("https://example.com/setup.apk").values["dangerous_extension"] == 1.0
    assert extract_url_features("http://xn--pypal-4ve.com/").values["has_punycode"] == 1.0
    assert extract_url_features("http://user@example.com/").values["has_userinfo"] == 1.0
    assert extract_url_features("http://example.com:8443/").values["nonstandard_port"] == 1.0


def test_url_rules_flag_phishing_patterns() -> None:
    features = extract_url_features("http://paypal-secure-verify.top/login")
    found = codes(url_rules(features))
    assert "url_brand_impersonation" in found
    assert "url_suspicious_tld" in found
    assert "url_sensitive_action" in found
    assert "url_no_tls" in found
    assert "url_hyphenated_host" in found


def test_url_rules_include_network_observations() -> None:
    features = extract_url_features("https://example.com/")
    network = NetworkObservation(
        hostname="example.com",
        resolves=True,
        blocked_reason="example.com resolves to 10.0.0.5",
        redirect_chain=("https://a.example", "https://b.example"),
        tls_valid=False,
        final_url="https://b.example",
    )
    found = codes(url_rules(features, network))
    assert {"url_ssrf_blocked", "url_redirect_chain", "url_tls_invalid"} <= found

    dns_failure = url_rules(features, NetworkObservation(hostname="gone.example", resolves=False))
    assert "url_dns_failure" in codes(dns_failure)


def test_text_features_detect_scam_language() -> None:
    text = (
        "URGENT!!! Your SBI account will be suspended in 24 hours. "
        "Verify your KYC now: http://sbi-kyc-update.online/verify Pay Rs 499 now!"
    )
    features = extract_text_features(text)
    assert features.url_count >= 1
    assert features.exclamations >= 3
    assert features.money_count >= 1
    assert {"urgency", "threat", "credential_theft", "suspicious_link"} <= features.categories


def test_text_rules_expose_indicators() -> None:
    features = extract_text_features(
        "URGENT: Verify your KYC now or your account will be suspended: http://sbi-kyc-update.online/verify"
    )
    found = codes(text_rules(features, kind="sms"))
    assert "txt_contains_link" in found
    assert "txt_urgency" in found
    assert "txt_credentials" in found


def test_extract_urls_handles_bare_domains_and_deduplicates() -> None:
    found = extract_urls("Go to www.example.com or https://example.com now. Also test.co.in/path")
    assert any("example.com" in url for url in found)
    assert len(found) == len({url.lower() for url in found})


def test_normalize_and_highlight() -> None:
    assert normalize_message_text("  Hello \u2019world\u2019  ") == "Hello 'world'"
    spans = highlight_phrases("Urgent: verify your account immediately")
    assert spans
    assert all(span["start"] < span["end"] for span in spans)
    assert spans == sorted(spans, key=lambda s: (s["start"], -(s["end"] - s["start"])))


def test_intel_indicators_group_by_source() -> None:
    hits = [
        IntelHit("url", "http://bad.example/x", "local-threat-db", "Exact URL match", "critical"),
        IntelHit("domain", "bad.example", "local-threat-db", "Domain match", "high"),
        IntelHit("domain", "bad.example", "URLhaus", "Feed match", "critical"),
    ]
    indicators = intel_indicators(hits)
    assert len(indicators) == 2
    local = next(item for item in indicators if item.source == "local-threat-db")
    assert local.severity == "critical"
    assert local.weight == 15.0
