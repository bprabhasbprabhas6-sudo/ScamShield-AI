"""Administrator and threat-browsing endpoint tests."""

from __future__ import annotations

import uuid

PHISHING_URL = "http://paypal-secure-verify.top/login"


def _scan(client, headers) -> dict:
    response = client.post("/api/v1/scan", json={"kind": "url", "content": PHISHING_URL}, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _threat_payload(value: str | None = None) -> dict:
    return {
        "indicator_type": "domain",
        "value": value or f"evil-{uuid.uuid4().hex[:10]}.example",
        "description": "Created by the automated test suite.",
        "severity": "critical",
        "source_name": "local-threat-db",
        "is_active": True,
    }


def test_admin_endpoints_reject_regular_users(client, demo_headers) -> None:
    for path in (
        "/api/v1/admin/overview",
        "/api/v1/admin/users",
        "/api/v1/admin/threats",
        "/api/v1/admin/feedback",
        "/api/v1/admin/reports",
        "/api/v1/admin/scans",
        "/api/v1/admin/logs",
    ):
        response = client.get(path, headers=demo_headers)
        assert response.status_code == 403, path


def test_admin_overview_users_and_patch(client, admin_headers, register_user) -> None:
    overview = client.get("/api/v1/admin/overview", headers=admin_headers)
    assert overview.status_code == 200
    assert "total_scans" in overview.json()

    token, user = register_user()
    listed = client.get("/api/v1/admin/users", params={"q": user["email"], "limit": 10}, headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["email"] == user["email"]

    patched = client.patch(
        f"/api/v1/admin/users/{user['id']}",
        json={"role": "admin"},
        headers=admin_headers,
    )
    assert patched.status_code == 200
    assert patched.json()["role"] == "admin"

    deactivated = client.patch(
        f"/api/v1/admin/users/{user['id']}",
        json={"is_active": False},
        headers=admin_headers,
    )
    assert deactivated.status_code == 200
    assert deactivated.json()["is_active"] is False
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401

    assert client.patch("/api/v1/admin/users/missing", json={"role": "user"}, headers=admin_headers).status_code == 404


def test_admin_cannot_deactivate_own_account(client, admin_headers, admin_auth) -> None:
    me = client.get("/api/v1/auth/me", headers=admin_headers)
    assert me.status_code == 200
    response = client.patch(
        f"/api/v1/admin/users/{me.json()['id']}",
        json={"is_active": False},
        headers=admin_headers,
    )
    assert response.status_code == 400
    assert "your own" in response.json()["detail"]


def test_admin_threat_crud_and_user_browse(client, admin_headers, demo_headers) -> None:
    payload = _threat_payload()
    created = client.post("/api/v1/admin/threats", json=payload, headers=admin_headers)
    assert created.status_code == 201, created.text
    threat = created.json()
    assert threat["value"] == payload["value"]
    assert threat["source"] == "local-threat-db"

    admin_list = client.get("/api/v1/admin/threats", params={"q": payload["value"]}, headers=admin_headers)
    assert admin_list.json()["total"] == 1

    public_list = client.get("/api/v1/threats", params={"q": payload["value"]}, headers=demo_headers)
    assert public_list.json()["total"] == 1
    assert public_list.json()["items"][0]["id"] == threat["id"]

    updated = client.patch(
        f"/api/v1/admin/threats/{threat['id']}",
        json={**payload, "severity": "medium", "is_active": False, "description": "Updated."},
        headers=admin_headers,
    )
    assert updated.status_code == 200
    assert updated.json()["severity"] == "medium"
    assert updated.json()["is_active"] is False
    assert client.get("/api/v1/threats", params={"q": payload["value"]}, headers=demo_headers).json()["total"] == 0

    logs = client.get("/api/v1/admin/logs", headers=admin_headers)
    assert logs.status_code == 200
    assert {item["action"] for item in logs.json()["items"]} >= {"threat.create", "threat.update"}

    assert client.delete(f"/api/v1/admin/threats/{threat['id']}", headers=admin_headers).status_code == 204
    assert (
        client.get("/api/v1/admin/threats", params={"q": payload["value"]}, headers=admin_headers).json()["total"] == 0
    )
    assert client.patch("/api/v1/admin/threats/missing", json=payload, headers=admin_headers).status_code == 404
    assert client.delete("/api/v1/admin/threats/missing", headers=admin_headers).status_code == 404


def test_admin_threat_validation_and_filters(client, admin_headers, demo_headers) -> None:
    invalid_type = {**_threat_payload(), "indicator_type": "ip"}
    assert client.post("/api/v1/admin/threats", json=invalid_type, headers=admin_headers).status_code == 422
    assert (
        client.post(
            "/api/v1/admin/threats", json={**_threat_payload(), "severity": "extreme"}, headers=admin_headers
        ).status_code
        == 422
    )

    assert client.get("/api/v1/threats").status_code == 401
    assert client.get("/api/v1/threats", params={"indicator_type": "ip"}, headers=demo_headers).status_code == 422

    domains = client.get("/api/v1/threats", params={"indicator_type": "domain", "limit": 2}, headers=demo_headers)
    assert domains.status_code == 200
    assert domains.json()["limit"] == 2
    assert all(item["indicator_type"] == "domain" for item in domains.json()["items"])
    assert len(domains.json()["items"]) <= 2

    paged = client.get("/api/v1/threats", params={"limit": 2, "offset": 2}, headers=demo_headers)
    assert paged.json()["offset"] == 2
    assert len(paged.json()["items"]) <= 2

    searched = client.get("/api/v1/threats", params={"q": "paypal-secure-verify"}, headers=demo_headers)
    assert any("paypal" in item["value"] for item in searched.json()["items"])


def test_admin_feedback_status_flow(client, admin_headers, demo_headers) -> None:
    scan = _scan(client, demo_headers)
    created = client.post(
        "/api/v1/feedback",
        json={"scan_id": scan["id"], "rating": 5, "comment": "Please review."},
        headers=demo_headers,
    )
    assert created.status_code == 201
    feedback_id = created.json()["id"]

    pending = client.get("/api/v1/admin/feedback", params={"status": "new"}, headers=admin_headers)
    assert pending.status_code == 200
    assert any(item["id"] == feedback_id for item in pending.json()["items"])

    reviewed = client.patch(
        f"/api/v1/admin/feedback/{feedback_id}",
        json={"status": "reviewed"},
        headers=admin_headers,
    )
    assert reviewed.status_code == 200
    assert reviewed.json()["status"] == "reviewed"
    assert any(
        item["id"] == feedback_id
        for item in client.get("/api/v1/admin/feedback", params={"status": "reviewed"}, headers=admin_headers).json()[
            "items"
        ]
    )

    assert (
        client.patch(
            f"/api/v1/admin/feedback/{feedback_id}",
            json={"status": "bogus"},
            headers=admin_headers,
        ).status_code
        == 422
    )
    assert (
        client.patch("/api/v1/admin/feedback/missing", json={"status": "resolved"}, headers=admin_headers).status_code
        == 404
    )


def test_admin_report_status_flow(client, admin_headers, demo_headers) -> None:
    content = f"http://report-{uuid.uuid4().hex[:8]}.example"
    created = client.post(
        "/api/v1/reports",
        json={"kind": "url", "content": content, "description": "Seen in a suspicious SMS."},
        headers=demo_headers,
    )
    assert created.status_code == 201
    report_id = created.json()["id"]

    open_reports = client.get("/api/v1/admin/reports", params={"status": "open"}, headers=admin_headers)
    assert open_reports.status_code == 200
    assert any(item["id"] == report_id for item in open_reports.json()["items"])

    triaged = client.patch(f"/api/v1/admin/reports/{report_id}", json={"status": "triaged"}, headers=admin_headers)
    assert triaged.status_code == 200
    assert triaged.json()["status"] == "triaged"
    assert any(
        item["id"] == report_id
        for item in client.get("/api/v1/admin/reports", params={"status": "triaged"}, headers=admin_headers).json()[
            "items"
        ]
    )

    resolved = client.patch(f"/api/v1/admin/reports/{report_id}", json={"status": "resolved"}, headers=admin_headers)
    assert resolved.status_code == 200
    assert (
        client.patch(f"/api/v1/admin/reports/{report_id}", json={"status": "bogus"}, headers=admin_headers).status_code
        == 422
    )
    assert (
        client.patch("/api/v1/admin/reports/missing", json={"status": "open"}, headers=admin_headers).status_code == 404
    )


def test_admin_all_scans(client, admin_headers, demo_headers) -> None:
    created = _scan(client, demo_headers)
    response = client.get(
        "/api/v1/admin/scans",
        params={"level": created["risk_level"], "limit": 10},
        headers=admin_headers,
    )
    assert response.status_code == 200
    assert response.json()["total"] >= 1
    assert any(item["id"] == created["id"] for item in response.json()["items"])
