"""FastAPI application factory.

Run with:  uvicorn scamshield.api.main:app --reload
"""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from ..config import settings
from ..db import SessionLocal, init_db
from ..detection.models import registry
from ..security import ValidationError
from .routers import admin, auth, awareness, dashboard, feedback, scan, scans, threats

logger = logging.getLogger("scamshield.api")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ANN201
    init_db()
    registry.load()
    try:
        from ..services.seed import seed_all

        db = SessionLocal()
        try:
            result = seed_all(db)
            logger.info("seed complete: %s", result)
        finally:
            db.close()
    except Exception:  # pragma: no cover - seeding must never block startup
        logger.exception("seeding failed")
    if settings.uses_default_secret:
        logger.warning(
            "SCAMSHIELD_SECRET_KEY is not set - using an insecure development key. Set it before exposing this service."
        )
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.version,
        description=(
            "AI-powered digital fraud detection for URLs, SMS and email. "
            "Scores are evidence-weighted warnings, not proof of fraud."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next):  # noqa: ANN001
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
        started = time.perf_counter()
        response = await call_next(request)
        duration_ms = int((time.perf_counter() - started) * 1000)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-Ms"] = str(duration_ms)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response

    @app.exception_handler(ValidationError)
    async def validation_handler(request: Request, exc: ValidationError):  # noqa: ANN001
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(Exception)
    async def unhandled_handler(request: Request, exc: Exception):  # noqa: ANN001
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        # Never leak stack traces or internal details to clients.
        return JSONResponse(status_code=500, content={"detail": "An internal error occurred"})

    for module in (auth, scan, scans, feedback, threats, dashboard, admin, awareness):
        app.include_router(module.router)

    @app.get("/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok", "version": settings.version, "environment": settings.environment}

    @app.get("/api/v1/models", tags=["meta"])
    def models() -> dict:
        return registry.status()

    @app.get("/api/v1/meta", tags=["meta"])
    def meta() -> dict:
        return {
            "name": settings.app_name,
            "version": settings.version,
            "scan_kinds": ["url", "sms", "email"],
            "live_url_fetch": settings.allow_live_url_fetch,
            "external_intel": settings.enable_external_intel,
            "risk_thresholds": {
                "low": settings.risk_low,
                "medium": settings.risk_medium,
                "high": settings.risk_high,
            },
            "default_credentials_warning": settings.uses_default_secret,
        }

    return app


app = create_app()
