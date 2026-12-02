"""Detection-engine orchestration and email header tests."""

from __future__ import annotations

import pytest

from scamshield.detection.engine import (
    analyse,
    analyse_text,
    analyse_url,
    domain_of,
    parse_email_headers,
)
from scamshield.security import ValidationError

PHISHING_HEADERS = """From: "PayPal Support" <security@paypal-secure-verify.top>
Reply-To: help@recovery-desk.top
Return-Path: bounce@mailer.top
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Verify your account

Please verify your account now or it will be suspended.
"""


def test_parse_email_headers_splits_header_block() -> None:
    headers, body = parse_email_headers(PHISHING_HEADERS)
    assert headers["from"].startswith('"PayPal Support"')
    assert headers["reply-to"] == "help@recovery-desk.top"
    assert "Please verify" in body


def test_parse_email_headers_ignores_plain_text() -> None:
    headers, body = parse_email_headers("Just a normal message\nwith two lines")
    assert headers == {}
    assert body.startswith("Just a normal message")


def test_analyse_url_without_database() -> None:
    bundle = analyse(None, "url", "http://paypal-secure-verify.top/login", network_enabled=False)
    assert bundle.kind == "url"
    assert bundle.risk_score >= 60
    assert bundle.risk_level in {"high", "critical"}
    assert bundle.indicators
    assert "feature_contributions" in bundle.details
    assert bundle.details["url"]["registrable_domain"] == "paypal-secure-verify.top"
    payload = bundle.to_dict()
    assert payload["details"]["url"]["host"] == "paypal-secure-verify.top"


def test_analyse_url_rejects_invalid_input() -> None:
    with pytest.raises(ValidationError):
        analyse_url(None, "not a url", network_enabled=False)


def test_analyse_text_sms() -> None:
    bundle = analyse_text(
        None,
        "sms",
        "URGENT: Your account will be suspended. Verify your KYC now: http://sbi-kyc-update.online/verify",
    )
    assert bundle.kind == "sms"
    assert bundle.risk_score >= 45
    assert {"txt_urgency", "txt_threat", "txt_credentials"} <= {i.code for i in bundle.indicators}
    assert bundle.details["text_stats"]["url_count"] >= 1
    assert bundle.details["highlighted"]


def test_analyse_email_flags_header_spoofing() -> None:
    bundle = analyse_text(None, "email", PHISHING_HEADERS)
    codes = {indicator.code for indicator in bundle.indicators}
    assert "email_brand_sender_mismatch" in codes
    assert "email_reply_to_mismatch" in codes
    assert "email_return_path_mismatch" in codes
    assert "email_auth_failure" in codes
    assert bundle.details["email_headers"]["from_domain"] == "paypal-secure-verify.top"
    assert bundle.risk_level in {"high", "critical"}


def test_analyse_dispatch_and_errors() -> None:
    assert analyse(None, "url", "https://www.example.com/", network_enabled=False).kind == "url"
    with pytest.raises(ValidationError):
        analyse(None, "pdf", "hello")
    with pytest.raises(ValidationError):
        analyse_text(None, "url", "hello")


def test_domain_of() -> None:
    assert domain_of("https://Sub.Example.com:8443/x") == "sub.example.com"
    assert domain_of("not a url") == ""
