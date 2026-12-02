"""Backend client for the Streamlit UI.

Uses the FastAPI service when it is reachable. If it is not (for example while
demoing a single command), the UI transparently runs the same API in-process
through Starlette's test client against the local database. Both paths exercise
identical endpoints, validation and business rules.
"""

from __future__ import annotations

from dataclasses import dataclass

import requests

from scamshield.config import settings

_LOCAL_CLIENT = None


class ApiError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def detect_mode(timeout: float = 0.8) -> str:
    try:
        response = requests.get(f"{settings.api_url.rstrip('/')}/health", timeout=timeout)
        if response.ok and response.json().get("status") == "ok":
            return "remote"
    except Exception:
        pass
    return "local"


def _local_client():
    global _LOCAL_CLIENT
    if _LOCAL_CLIENT is None:
        from fastapi.testclient import TestClient

        from scamshield.api.main import app
        from scamshield.db import SessionLocal, init_db
        from scamshield.services.seed import seed_all

        init_db()
        db = SessionLocal()
        try:
            seed_all(db)
        finally:
            db.close()
        _LOCAL_CLIENT = TestClient(app, raise_server_exceptions=False)
    return _LOCAL_CLIENT


@dataclass
class Backend:
    mode: str = "remote"
    token: str | None = None
    timeout: float = 75.0

    def request(
        self,
        method: str,
        path: str,
        *,
        json: dict | None = None,
        params: dict | None = None,
        auth: bool = True,
        raw: bool = False,
    ):
        headers: dict[str, str] = {}
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.mode == "remote":
            try:
                response = requests.request(
                    method,
                    f"{settings.api_url.rstrip('/')}{path}",
                    json=json,
                    params=params,
                    headers=headers,
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                raise ApiError(503, f"Cannot reach the ScamShield API at {settings.api_url}: {exc}") from exc
        else:
            response = _local_client().request(method, path, json=json, params=params, headers=headers)
        if response.status_code >= 400:
            try:
                payload = response.json()
                detail = payload.get("detail") if isinstance(payload, dict) else str(payload)
            except Exception:
                detail = response.text[:300]
            if isinstance(detail, list) and detail:
                first = detail[0]
                detail = first.get("msg", str(first)) if isinstance(first, dict) else str(first)
            raise ApiError(response.status_code, str(detail or f"Request failed ({response.status_code})"))
        if raw:
            return response.content
        if response.status_code == 204 or not response.content:
            return {}
        return response.json()

    # --- auth ---------------------------------------------------------
    def login(self, email: str, password: str) -> dict:
        return self.request("POST", "/api/v1/auth/login", json={"email": email, "password": password}, auth=False)

    def register(self, email: str, password: str, full_name: str = "") -> dict:
        return self.request(
            "POST",
            "/api/v1/auth/register",
            json={"email": email, "password": password, "full_name": full_name},
            auth=False,
        )

    def me(self) -> dict:
        return self.request("GET", "/api/v1/auth/me")

    def change_password(self, current_password: str, new_password: str) -> None:
        self.request(
            "POST",
            "/api/v1/auth/change-password",
            json={"current_password": current_password, "new_password": new_password},
        )

    # --- scanning -----------------------------------------------------
    def scan(self, kind: str, content: str, *, subject: str | None = None, sender: str | None = None) -> dict:
        payload: dict = {"kind": kind, "content": content}
        if subject:
            payload["subject"] = subject
        if sender:
            payload["sender"] = sender
        return self.request("POST", "/api/v1/scan", json=payload)

    def history(self, **params) -> dict:
        return self.request(
            "GET", "/api/v1/scans/history", params={k: v for k, v in params.items() if v not in (None, "")}
        )

    def scan_detail(self, scan_id: str) -> dict:
        return self.request("GET", f"/api/v1/scans/{scan_id}")

    def delete_scan(self, scan_id: str) -> dict:
        return self.request("DELETE", f"/api/v1/scans/{scan_id}")

    def delete_all_scans(self) -> dict:
        return self.request("DELETE", "/api/v1/scans")

    def bookmark(self, scan_id: str) -> dict:
        return self.request("POST", f"/api/v1/scans/{scan_id}/bookmark")

    def scan_pdf(self, scan_id: str) -> bytes:
        return self.request("GET", f"/api/v1/scans/{scan_id}/report.pdf", raw=True)

    # --- feedback -----------------------------------------------------
    def feedback(self, scan_id: str | None, rating: int, verdict_correct: bool | None, comment: str = "") -> dict:
        return self.request(
            "POST",
            "/api/v1/feedback",
            json={"scan_id": scan_id, "rating": rating, "verdict_correct": verdict_correct, "comment": comment},
        )

    def report_content(self, kind: str, content: str, description: str = "") -> dict:
        return self.request(
            "POST", "/api/v1/reports", json={"kind": kind, "content": content, "description": description}
        )

    # --- dashboard ----------------------------------------------------
    def stats(self) -> dict:
        return self.request("GET", "/api/v1/dashboard/stats")

    def notifications(self) -> dict:
        return self.request("GET", "/api/v1/notifications")

    def mark_notifications_read(self) -> dict:
        return self.request("POST", "/api/v1/notifications/read")

    # --- intelligence & awareness ------------------------------------
    def threats(self, **params) -> dict:
        return self.request("GET", "/api/v1/threats", params={k: v for k, v in params.items() if v not in (None, "")})

    def articles(self, category: str | None = None) -> dict:
        return self.request(
            "GET", "/api/v1/awareness/articles", params={"category": category} if category else None, auth=False
        )

    def article(self, slug: str) -> dict:
        return self.request("GET", f"/api/v1/awareness/articles/{slug}", auth=False)

    def quiz(self) -> dict:
        return self.request("GET", "/api/v1/awareness/quiz", auth=False)

    def submit_quiz(self, answers: dict[str, int]) -> dict:
        return self.request("POST", "/api/v1/awareness/quiz/submit", json={"answers": answers}, auth=False)

    # --- admin --------------------------------------------------------
    def admin_overview(self) -> dict:
        return self.request("GET", "/api/v1/admin/overview")

    def admin_users(self, q: str = "") -> dict:
        return self.request("GET", "/api/v1/admin/users", params={"q": q})

    def admin_update_user(self, user_id: str, **changes) -> dict:
        return self.request("PATCH", f"/api/v1/admin/users/{user_id}", json=changes)

    def admin_threats(self, **params) -> dict:
        return self.request(
            "GET", "/api/v1/admin/threats", params={k: v for k, v in params.items() if v not in (None, "")}
        )

    def admin_create_threat(self, **payload) -> dict:
        return self.request("POST", "/api/v1/admin/threats", json=payload)

    def admin_update_threat(self, threat_id: str, **payload) -> dict:
        return self.request("PATCH", f"/api/v1/admin/threats/{threat_id}", json=payload)

    def admin_delete_threat(self, threat_id: str) -> dict:
        return self.request("DELETE", f"/api/v1/admin/threats/{threat_id}")

    def admin_feedback(self, status: str | None = None) -> dict:
        return self.request("GET", "/api/v1/admin/feedback", params={"status": status} if status else None)

    def admin_update_feedback(self, feedback_id: str, status: str) -> dict:
        return self.request("PATCH", f"/api/v1/admin/feedback/{feedback_id}", json={"status": status})

    def admin_reports(self) -> dict:
        return self.request("GET", "/api/v1/admin/reports")

    def admin_update_report(self, report_id: str, status: str) -> dict:
        return self.request("PATCH", f"/api/v1/admin/reports/{report_id}", json={"status": status})

    def admin_scans(self, **params) -> dict:
        return self.request(
            "GET", "/api/v1/admin/scans", params={k: v for k, v in params.items() if v not in (None, "")}
        )

    def admin_logs(self) -> dict:
        return self.request("GET", "/api/v1/admin/logs")

    # --- meta ---------------------------------------------------------
    def meta(self) -> dict:
        return self.request("GET", "/api/v1/meta", auth=False)

    def model_status(self) -> dict:
        return self.request("GET", "/api/v1/models", auth=False)
