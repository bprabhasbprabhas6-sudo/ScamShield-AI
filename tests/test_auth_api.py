"""Authentication endpoint tests."""

from __future__ import annotations

from scamshield.models import User
from scamshield.security import create_access_token


def test_register_returns_token_and_profile(client, register_user) -> None:
    token, user = register_user()
    assert token
    assert user["role"] == "user"
    assert user["is_active"] is True
    assert user["email"].endswith("@example.com")

    response = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.json()["id"] == user["id"]


def test_register_duplicate_email_is_rejected(client) -> None:
    payload = {"email": "duplicate@example.com", "password": "TestPass123!", "full_name": "Dup"}
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201
    duplicate = client.post("/api/v1/auth/register", json=payload)
    assert duplicate.status_code == 422
    assert "already exists" in duplicate.json()["detail"]


def test_register_validates_email_and_password(client) -> None:
    assert (
        client.post("/api/v1/auth/register", json={"email": "not-an-email", "password": "TestPass123!"}).status_code
        == 422
    )
    assert (
        client.post("/api/v1/auth/register", json={"email": "ok@example.com", "password": "short"}).status_code == 422
    )


def test_login_success_and_failure(client, register_user) -> None:
    _, user = register_user(password="TestPass123!")
    good = client.post("/api/v1/auth/login", json={"email": user["email"], "password": "TestPass123!"})
    assert good.status_code == 200
    assert good.json()["token_type"] == "bearer"
    bad = client.post("/api/v1/auth/login", json={"email": user["email"], "password": "wrong-password"})
    assert bad.status_code == 401
    unknown = client.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": "whatever"})
    assert unknown.status_code == 401


def test_change_password_flow(client, register_user) -> None:
    token, user = register_user(password="OldPass123!")
    headers = {"Authorization": f"Bearer {token}"}
    changed = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "OldPass123!", "new_password": "NewPass123!"},
        headers=headers,
    )
    assert changed.status_code == 204
    assert (
        client.post("/api/v1/auth/login", json={"email": user["email"], "password": "OldPass123!"}).status_code == 401
    )
    assert (
        client.post("/api/v1/auth/login", json={"email": user["email"], "password": "NewPass123!"}).status_code == 200
    )


def test_change_password_rejects_wrong_current(client, register_user) -> None:
    token, _ = register_user(password="OldPass123!")
    response = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "wrong", "new_password": "NewPass123!"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 400


def test_inactive_account_cannot_authenticate(client, register_user, db) -> None:
    _, user = register_user(password="TestPass123!")
    row = db.get(User, user["id"])
    row.is_active = False
    db.commit()
    login = client.post("/api/v1/auth/login", json={"email": user["email"], "password": "TestPass123!"})
    assert login.status_code == 401


def test_missing_invalid_and_expired_tokens(client) -> None:
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    expired = create_access_token("someone", expires_minutes=-5)
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_auth_rate_limit_returns_429(client) -> None:
    attempts = [
        client.post("/api/v1/auth/login", json={"email": "ghost@example.com", "password": "x"}) for _ in range(20)
    ]
    assert all(response.status_code == 401 for response in attempts)
    blocked = client.post("/api/v1/auth/login", json={"email": "ghost@example.com", "password": "x"})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
