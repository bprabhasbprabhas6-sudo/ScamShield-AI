"""Scan, history, bookmark, feedback and report endpoint tests."""

from __future__ import annotations

import uuid

from scamshield.security import scan_limiter

PHISHING_URL = "http://paypal-secure-verify.top/login"
BENIGN_URL = "https://github.com/openai/openai-python"
SCAM_SMS = (
    "URGENT: Your SBI account will be suspended in 24 hours. Verify your KYC now: http://sbi-kyc-update.online/verify"
)
BENIGN_SMS = "Your OTP for HDFC Bank login is 483920. Do not share this code with anyone."
SPOOFED_EMAIL = """From: "Microsoft Account Team" <security@microsoft-account-verify.top>
Reply-To: recovery@helpdesk-mail.top
Authentication-Results: spf=fail dkim=fail
Subject: Verify your account

Verify your account immediately or it will be suspended.
"""


def _scan(client, headers, kind: str, content: str, **extra) -> dict:
    response = client.post("/api/v1/scan", json={"kind": kind, "content": content, **extra}, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def test_scans_require_authentication(client) -> None:
    assert client.post("/api/v1/scan/url", json={"url": PHISHING_URL}).status_code == 401
    assert client.get("/api/v1/scans/history").status_code == 401


def test_scan_rate_limit_returns_429(client, demo_headers, monkeypatch) -> None:
    monkeypatch.setattr(scan_limiter, "check", lambda key, cost=1: (False, 7))
    response = client.post("/api/v1/scan", json={"kind": "url", "content": PHISHING_URL}, headers=demo_headers)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "7"


def test_url_scan_matches_threat_intelligence(client, demo_headers) -> None:
    payload = _scan(client, demo_headers, "url", PHISHING_URL)
    assert payload["kind"] == "url"
    assert payload["risk_score"] >= 70
    assert payload["risk_level"] in {"high", "critical"}
    assert payload["result"]["ml_probability"] > 0
    assert payload["indicators"]
    assert payload["details"]["url"]["registrable_domain"] == "paypal-secure-verify.top"
    assert payload["details"]["intel_hits"]
    assert payload["result"]["breakdown"]["intel_component"] == 15.0


def test_sms_scan_and_benign_message(client, demo_headers) -> None:
    scam = _scan(client, demo_headers, "sms", SCAM_SMS)
    assert scam["risk_level"] in {"high", "critical"}
    assert "txt_contains_link" in {item["code"] for item in scam["indicators"]}

    benign = _scan(client, demo_headers, "sms", BENIGN_SMS)
    assert benign["risk_level"] in {"low", "medium"}
    assert benign["risk_score"] < 45


def test_email_scan_with_headers(client, demo_headers) -> None:
    payload = _scan(client, demo_headers, "email", SPOOFED_EMAIL)
    codes = {item["code"] for item in payload["indicators"]}
    assert "email_auth_failure" in codes
    assert "email_reply_to_mismatch" in codes
    assert payload["details"]["email_headers"]["from_domain"] == "microsoft-account-verify.top"
    assert payload["risk_level"] in {"high", "critical"}


def test_email_endpoint_accepts_subject_and_sender(client, demo_headers) -> None:
    response = client.post(
        "/api/v1/scan/email",
        json={"text": "Please review the attached invoice.", "subject": "Invoice", "sender": "billing@example.com"},
        headers=demo_headers,
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["kind"] == "email"
    assert payload["meta"]["subject"] == "Invoice"


def test_scan_validation_errors(client, demo_headers) -> None:
    assert (
        client.post("/api/v1/scan", json={"kind": "pdf", "content": "hello"}, headers=demo_headers).status_code == 422
    )
    assert (
        client.post("/api/v1/scan", json={"kind": "url", "content": "not a url"}, headers=demo_headers).status_code
        == 422
    )
    assert client.post("/api/v1/scan", json={"kind": "sms", "content": ""}, headers=demo_headers).status_code == 422


def test_history_detail_filters_and_pdf(client, demo_headers) -> None:
    phishing = _scan(client, demo_headers, "url", PHISHING_URL)
    _scan(client, demo_headers, "sms", BENIGN_SMS)

    history = client.get("/api/v1/scans/history", headers=demo_headers)
    assert history.status_code == 200
    assert history.json()["total"] == 2

    filtered = client.get("/api/v1/scans/history", params={"kind": "url", "level": "critical"}, headers=demo_headers)
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["id"] == phishing["id"]

    searched = client.get("/api/v1/scans/history", params={"search": "paypal"}, headers=demo_headers)
    assert searched.json()["total"] >= 1

    detail = client.get(f"/api/v1/scans/{phishing['id']}", headers=demo_headers)
    assert detail.status_code == 200
    assert detail.json()["content"] == PHISHING_URL

    pdf = client.get(f"/api/v1/scans/{phishing['id']}/report.pdf", headers=demo_headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF")

    assert client.get("/api/v1/scans/does-not-exist", headers=demo_headers).status_code == 404
    assert client.get("/api/v1/scans/does-not-exist/report.pdf", headers=demo_headers).status_code == 404


def test_history_cannot_read_other_users_scans(client, demo_headers, register_user) -> None:
    scan = _scan(client, demo_headers, "url", PHISHING_URL)
    other_token, _ = register_user()
    response = client.get(f"/api/v1/scans/{scan['id']}", headers={"Authorization": f"Bearer {other_token}"})
    assert response.status_code == 404


def test_bookmark_toggle_and_filter(client, demo_headers) -> None:
    scan = _scan(client, demo_headers, "url", PHISHING_URL)
    first = client.post(f"/api/v1/scans/{scan['id']}/bookmark", headers=demo_headers)
    assert first.status_code == 200 and first.json()["bookmarked"] is True

    bookmarked = client.get("/api/v1/scans/history", params={"bookmarked": True}, headers=demo_headers)
    assert bookmarked.json()["total"] == 1

    second = client.post(f"/api/v1/scans/{scan['id']}/bookmark", headers=demo_headers)
    assert second.json()["bookmarked"] is False
    assert client.post("/api/v1/scans/nope/bookmark", headers=demo_headers).status_code == 404


def test_delete_single_and_all_scans(client, demo_headers) -> None:
    first = _scan(client, demo_headers, "url", PHISHING_URL)
    _scan(client, demo_headers, "sms", BENIGN_SMS)

    assert client.delete(f"/api/v1/scans/{first['id']}", headers=demo_headers).status_code == 204
    assert client.delete(f"/api/v1/scans/{first['id']}", headers=demo_headers).status_code == 404

    remaining = client.delete("/api/v1/scans", headers=demo_headers)
    assert remaining.status_code == 200
    assert remaining.json()["deleted"] == 1
    assert client.get("/api/v1/scans/history", headers=demo_headers).json()["total"] == 0


def test_feedback_flow(client, demo_headers) -> None:
    scan = _scan(client, demo_headers, "url", PHISHING_URL)
    created = client.post(
        "/api/v1/feedback",
        json={"scan_id": scan["id"], "rating": 5, "verdict_correct": True, "comment": "Helpful"},
        headers=demo_headers,
    )
    assert created.status_code == 201
    assert created.json()["rating"] == 5

    mine = client.get("/api/v1/feedback/mine", headers=demo_headers)
    assert mine.status_code == 200
    assert mine.json()["total"] == 1
    assert mine.json()["items"][0]["scan_id"] == scan["id"]

    assert (
        client.post("/api/v1/feedback", json={"scan_id": "missing", "rating": 4}, headers=demo_headers).status_code
        == 422
    )


def test_feedback_on_another_users_scan_is_rejected(client, demo_headers, register_user) -> None:
    scan = _scan(client, demo_headers, "url", PHISHING_URL)
    other_token, _ = register_user()
    response = client.post(
        "/api/v1/feedback",
        json={"scan_id": scan["id"], "rating": 3},
        headers={"Authorization": f"Bearer {other_token}"},
    )
    assert response.status_code == 422


def test_report_submission(client, demo_headers) -> None:
    response = client.post(
        "/api/v1/reports",
        json={
            "kind": "url",
            "content": f"http://suspicious-{uuid.uuid4().hex[:6]}.example",
            "description": "Seen in SMS",
        },
        headers=demo_headers,
    )
    assert response.status_code == 201
    assert response.json()["status"] == "open"
    assert client.post("/api/v1/reports", json={"kind": "url", "content": ""}, headers=demo_headers).status_code == 422


def test_dashboard_stats_and_notifications(client, demo_headers) -> None:
    _scan(client, demo_headers, "url", PHISHING_URL)
    stats = client.get("/api/v1/dashboard/stats", headers=demo_headers)
    assert stats.status_code == 200
    body = stats.json()
    assert body["total_scans"] == 1
    assert body["by_kind"]["url"] == 1
    assert body["model_status"]["url_model"]["loaded"] is True

    notifications = client.get("/api/v1/notifications", headers=demo_headers)
    assert notifications.status_code == 200
    assert notifications.json()["unread"] >= 1
    read = client.post("/api/v1/notifications/read", headers=demo_headers)
    assert read.json()["updated"] >= 1
