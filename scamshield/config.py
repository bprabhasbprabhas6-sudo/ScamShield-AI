"""Application configuration.

Settings are read from environment variables (optionally via a local ``.env``
file).  A single immutable ``settings`` instance is shared across the app.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

try:  # python-dotenv is optional
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
except Exception:  # pragma: no cover - optional dependency
    pass


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SECRET = "dev-only-insecure-secret-change-me-32bytes"


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _list(name: str, default: str = "") -> list[str]:
    raw = os.getenv(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    app_name: str = "ScamShield AI"
    version: str = "1.0.0"
    environment: str = field(default_factory=lambda: os.getenv("SCAMSHIELD_ENV", "development"))

    # --- auth -------------------------------------------------------------
    secret_key: str = field(default_factory=lambda: os.getenv("SCAMSHIELD_SECRET_KEY", DEFAULT_SECRET))
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = field(default_factory=lambda: _int("SCAMSHIELD_TOKEN_MINUTES", 720))
    password_min_length: int = 8

    # --- storage ----------------------------------------------------------
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'scamshield.db').as_posix()}")
    )
    model_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SCAMSHIELD_MODEL_DIR", str(BASE_DIR / "artifacts")))
    )
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("SCAMSHIELD_DATA_DIR", str(BASE_DIR / "data"))))

    # --- detection --------------------------------------------------------
    risk_low: int = 20
    risk_medium: int = 45
    risk_high: int = 70

    # --- url inspection (SSRF hardened) ----------------------------------
    allow_live_url_fetch: bool = field(default_factory=lambda: _bool("SCAMSHIELD_ALLOW_LIVE_FETCH", False))
    dns_lookup_enabled: bool = field(default_factory=lambda: _bool("SCAMSHIELD_DNS_LOOKUP", True))
    url_fetch_timeout: float = field(default_factory=lambda: _float("SCAMSHIELD_FETCH_TIMEOUT", 4.0))
    url_max_bytes: int = field(default_factory=lambda: _int("SCAMSHIELD_FETCH_MAX_BYTES", 200_000))
    url_max_redirects: int = field(default_factory=lambda: _int("SCAMSHIELD_FETCH_MAX_REDIRECTS", 3))
    user_agent: str = "ScamShieldAI/1.0 (+security-analysis; non-interactive)"

    # --- threat intelligence ---------------------------------------------
    enable_external_intel: bool = field(default_factory=lambda: _bool("SCAMSHIELD_EXTERNAL_INTEL", False))
    virustotal_api_key: str = field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY", ""))
    urlhaus_enabled: bool = field(default_factory=lambda: _bool("SCAMSHIELD_URLHAUS", False))
    intel_timeout: float = field(default_factory=lambda: _float("SCAMSHIELD_INTEL_TIMEOUT", 5.0))

    # --- api --------------------------------------------------------------
    api_host: str = field(default_factory=lambda: os.getenv("SCAMSHIELD_API_HOST", "127.0.0.1"))
    api_port: int = field(default_factory=lambda: _int("SCAMSHIELD_API_PORT", 8000))
    api_url: str = field(default_factory=lambda: os.getenv("SCAMSHIELD_API_URL", "http://127.0.0.1:8000"))
    cors_origins: list[str] = field(
        default_factory=lambda: _list("SCAMSHIELD_CORS_ORIGINS", "http://localhost:8501,http://127.0.0.1:8501")
    )
    rate_limit_per_minute: int = field(default_factory=lambda: _int("SCAMSHIELD_RATE_LIMIT", 60))

    # --- misc -------------------------------------------------------------
    admin_emails: list[str] = field(default_factory=lambda: _list("SCAMSHIELD_ADMIN_EMAILS", "admin@scamshield.ai"))
    max_input_chars: int = 20_000

    @property
    def is_development(self) -> bool:
        return self.environment.lower() in {"development", "dev", "local", "test"}

    @property
    def uses_default_secret(self) -> bool:
        return self.secret_key == DEFAULT_SECRET


settings = Settings()
