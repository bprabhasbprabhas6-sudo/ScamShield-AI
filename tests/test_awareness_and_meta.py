"""Public awareness content, API metadata and middleware tests."""

from __future__ import annotations

from scamshield.services.awareness_service import QUIZ_QUESTIONS


def test_health_and_meta_endpoints(client) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["version"]

    meta = client.get("/api/v1/meta")
    assert meta.status_code == 200
    body = meta.json()
    assert body["scan_kinds"] == ["url", "sms", "email"]
    assert body["risk_thresholds"] == {"low": 20, "medium": 45, "high": 70}
    assert body["live_url_fetch"] is False
    assert body["external_intel"] is False

    models = client.get("/api/v1/models")
    assert models.status_code == 200
    assert "url_model" in models.json()
    assert "text_model" in models.json()


def test_security_headers_and_request_id(client) -> None:
    response = client.get("/health", headers={"x-request-id": "test-request-123"})
    assert response.status_code == 200
    assert response.headers["x-request-id"] == "test-request-123"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "camera=()" in response.headers["permissions-policy"]
    assert int(response.headers["x-process-time-ms"]) >= 0

    generated = client.get("/health")
    assert generated.headers["x-request-id"] != "test-request-123"


def test_cors_preflight(client) -> None:
    response = client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": "http://localhost:8501",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:8501"


def test_openapi_schema(client) -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"].startswith("ScamShield AI")
    assert "/api/v1/scan" in schema["paths"]


def test_articles_are_public_and_filterable(client) -> None:
    response = client.get("/api/v1/awareness/articles")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == len(body["items"]) == 6
    assert body["categories"] == sorted(body["categories"])
    assert all("body_md" not in item for item in body["items"])

    filtered = client.get("/api/v1/awareness/articles", params={"category": "phishing"})
    assert filtered.status_code == 200
    assert filtered.json()["items"]
    assert all(item["category"] == "phishing" for item in filtered.json()["items"])

    slug = body["items"][0]["slug"]
    detail = client.get(f"/api/v1/awareness/articles/{slug}")
    assert detail.status_code == 200
    assert detail.json()["body_md"]
    assert detail.json()["slug"] == slug
    assert client.get("/api/v1/awareness/articles/does-not-exist").status_code == 404


def test_quiz_public_and_grading(client) -> None:
    quiz = client.get("/api/v1/awareness/quiz")
    assert quiz.status_code == 200
    assert quiz.json()["total"] == len(QUIZ_QUESTIONS) == 8
    assert all("answer" not in question for question in quiz.json()["questions"])
    assert all(len(question["options"]) >= 2 for question in quiz.json()["questions"])

    answers = {question["id"]: question["answer"] for question in QUIZ_QUESTIONS}
    graded = client.post("/api/v1/awareness/quiz/submit", json={"answers": answers})
    assert graded.status_code == 200
    body = graded.json()
    assert body["score"] == body["total"] == 8
    assert body["percent"] == 100
    assert all(item["correct"] for item in body["results"])
    assert all(item["explanation"] for item in body["results"])

    empty = client.post("/api/v1/awareness/quiz/submit", json={"answers": {}})
    assert empty.json()["score"] == 0
    assert len(empty.json()["results"]) == 8
    assert client.post("/api/v1/awareness/quiz/submit", json={"answers": []}).status_code == 422
