"""Shared pytest fixtures.

The environment is configured *before* any ``scamshield`` module is imported so
that the shared settings object, the SQLAlchemy engine and the rate limiters all
point at an isolated test database and never touch the network.
"""

from __future__ import annotations

import os
import tempfile
import uuid
from pathlib import Path

import pytest

TEST_ROOT = Path(tempfile.mkdtemp(prefix="scamshield-tests-"))
os.environ["SCAMSHIELD_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{(TEST_ROOT / 'test.db').as_posix()}"
os.environ["SCAMSHIELD_SECRET_KEY"] = "test-secret-key-please-do-not-use-in-production"
os.environ["SCAMSHIELD_DNS_LOOKUP"] = "false"
os.environ["SCAMSHIELD_ALLOW_LIVE_FETCH"] = "false"
os.environ["SCAMSHIELD_EXTERNAL_INTEL"] = "false"
os.environ["SCAMSHIELD_RATE_LIMIT"] = "10000"
os.environ.pop("VIRUSTOTAL_API_KEY", None)

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import delete  # noqa: E402

from scamshield.api.main import create_app  # noqa: E402
from scamshield.db import SessionLocal, init_db  # noqa: E402
from scamshield.models import (  # noqa: E402
    AdminLog,
    Bookmark,
    Feedback,
    Notification,
    Report,
    Scan,
    ScanResult,
    ThreatIndicator,
)
from scamshield.security import auth_limiter, scan_limiter  # noqa: E402
from scamshield.services.seed import ensure_demo_users, seed_reference_data  # noqa: E402

DEMO_EMAIL = "demo@scamshield.ai"
DEMO_PASSWORD = "Demo@12345"
ADMIN_EMAIL = "admin@scamshield.ai"
ADMIN_PASSWORD = "Admin@12345"


@pytest.fixture(scope="session")
def application():
    init_db()
    db = SessionLocal()
    try:
        seed_reference_data(db)
        ensure_demo_users(db)
    finally:
        db.close()
    return create_app()


@pytest.fixture(scope="session")
def client(application):
    # Deliberately not used as a context manager: lifespan seeding is skipped so
    # tests start from an empty runtime dataset and stay fast.
    test_client = TestClient(application)
    yield test_client
    test_client.close()


@pytest.fixture(autouse=True)
def isolated_runtime():
    """Clear per-test runtime rows and rate-limit buckets before each test."""
    # Ensure schema exists even for unit tests that don't request API fixtures.
    from scamshield.db import Base, engine

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        for model in (
            AdminLog,
            Bookmark,
            Feedback,
            Report,
            Notification,
            ThreatIndicator,
            ScanResult,
            Scan,
        ):
            db.execute(delete(model))
        db.commit()
    finally:
        db.close()
    scan_limiter.reset()
    auth_limiter.reset()
    yield


@pytest.fixture()
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _login(client: TestClient, email: str, password: str) -> dict:
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture(scope="session")
def demo_auth(client) -> dict:
    return _login(client, DEMO_EMAIL, DEMO_PASSWORD)


@pytest.fixture(scope="session")
def admin_auth(client) -> dict:
    return _login(client, ADMIN_EMAIL, ADMIN_PASSWORD)


@pytest.fixture()
def demo_headers(demo_auth) -> dict:
    return {"Authorization": f"Bearer {demo_auth['access_token']}"}


@pytest.fixture()
def admin_headers(admin_auth) -> dict:
    return {"Authorization": f"Bearer {admin_auth['access_token']}"}


@pytest.fixture()
def register_user(client):
    """Factory that creates a fresh account and returns (token, user)."""

    def _register(password: str = "TestPass123!") -> tuple[str, dict]:
        email = f"user-{uuid.uuid4().hex[:10]}@example.com"
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": password, "full_name": "Test User"},
        )
        assert response.status_code == 201, response.text
        payload = response.json()
        return payload["access_token"], payload["user"]

    return _register
