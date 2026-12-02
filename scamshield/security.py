"""Authentication primitives, input sanitisation and rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import threading
import time
import unicodedata
from collections import deque
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from .config import settings

# --------------------------------------------------------------------------
# Password hashing (bcrypt, with a SHA-256 pre-hash to support >72 byte input)
# --------------------------------------------------------------------------


def _prehash(password: str) -> bytes:
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(password), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------
# JWT
# --------------------------------------------------------------------------


def create_access_token(subject: str, role: str = "user", expires_minutes: int | None = None) -> str:
    now = datetime.now(timezone.utc)
    minutes = expires_minutes or settings.access_token_minutes
    payload = {
        "sub": subject,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
        "iss": "scamshield-ai",
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT. Raises ``jwt.PyJWTError`` on failure."""
    return jwt.decode(
        token,
        settings.secret_key,
        algorithms=[settings.jwt_algorithm],
        issuer="scamshield-ai",
        options={"require": ["exp", "sub"]},
    )


# --------------------------------------------------------------------------
# Input sanitisation
# --------------------------------------------------------------------------

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


class ValidationError(ValueError):
    """Raised when user input is unusable or unsafe to process."""


def sanitize_text(value: str, *, max_chars: int | None = None, field: str = "input") -> str:
    """Normalise user supplied text and reject unusable payloads.

    * Unicode NFKC normalisation (defeats homoglyph tricks in display layers)
    * strips zero-width and control characters
    * collapses excessive blank lines
    * enforces a hard length cap
    """
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be text")
    limit = max_chars or settings.max_input_chars
    text = unicodedata.normalize("NFKC", value)
    text = _ZERO_WIDTH.sub("", text)
    text = _CONTROL_CHARS.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    text = re.sub(r"\n{4,}", "\n\n\n", text)
    if not text:
        raise ValidationError(f"{field} cannot be empty")
    if len(text) > limit:
        raise ValidationError(f"{field} exceeds the {limit:,} character limit")
    return text


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")


def validate_email(email: str) -> str:
    cleaned = sanitize_text(email, max_chars=255, field="email").lower()
    if not _EMAIL_RE.match(cleaned):
        raise ValidationError("enter a valid email address")
    return cleaned


def validate_password(password: str) -> str:
    if not isinstance(password, str):
        raise ValidationError("password must be text")
    if len(password) < settings.password_min_length:
        raise ValidationError(f"password must be at least {settings.password_min_length} characters")
    if len(password) > 256:
        raise ValidationError("password is too long")
    if password.strip() == "":
        raise ValidationError("password cannot be blank")
    return password


# --------------------------------------------------------------------------
# Rate limiting (single-process sliding window; swap for Redis in prod)
# --------------------------------------------------------------------------


class SlidingWindowRateLimiter:
    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, cost: int = 1) -> tuple[bool, int]:
        """Return ``(allowed, retry_after_seconds)``."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            cutoff = now - self.window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) + cost > self.limit:
                retry = int(self.window - (now - bucket[0])) + 1 if bucket else self.window
                return False, max(retry, 1)
            bucket.extend([now] * cost)
            if len(self._hits) > 10_000:  # crude memory guard
                for stale in [k for k, v in self._hits.items() if not v or v[-1] < cutoff]:
                    self._hits.pop(stale, None)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


scan_limiter = SlidingWindowRateLimiter(limit=max(settings.rate_limit_per_minute // 2, 10))
auth_limiter = SlidingWindowRateLimiter(limit=20)


def constant_time_compare(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
