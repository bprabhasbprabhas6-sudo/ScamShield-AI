"""Unit tests for password hashing, JWT handling, sanitisation and rate limits."""

from __future__ import annotations

import jwt
import pytest

from scamshield.security import (
    SlidingWindowRateLimiter,
    ValidationError,
    constant_time_compare,
    create_access_token,
    decode_access_token,
    hash_password,
    sanitize_text,
    validate_email,
    validate_password,
    verify_password,
)


def test_password_hash_roundtrip() -> None:
    digest = hash_password("CorrectHorse42")
    assert digest.startswith("$2")
    assert digest != "CorrectHorse42"
    assert verify_password("CorrectHorse42", digest)
    assert not verify_password("wrong-password", digest)


def test_password_hash_supports_long_input() -> None:
    # bcrypt caps at 72 bytes; the SHA-256 pre-hash must remove that limit.
    long_password = "a" * 200
    digest = hash_password(long_password)
    assert verify_password(long_password, digest)
    assert not verify_password("a" * 199, digest)


def test_verify_password_rejects_malformed_hash() -> None:
    assert verify_password("anything", "not-a-bcrypt-hash") is False
    assert verify_password("anything", "") is False


def test_access_token_roundtrip() -> None:
    token = create_access_token("user-123", role="admin")
    payload = decode_access_token(token)
    assert payload["sub"] == "user-123"
    assert payload["role"] == "admin"
    assert payload["iss"] == "scamshield-ai"


def test_expired_access_token_is_rejected() -> None:
    token = create_access_token("user-123", expires_minutes=-5)
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token)


def test_tampered_access_token_is_rejected() -> None:
    token = create_access_token("user-123")
    tampered = token[:-3] + ("abc" if not token.endswith("abc") else "xyz")
    with pytest.raises(jwt.PyJWTError):
        decode_access_token(tampered)


def test_sanitize_strips_zero_width_and_control_characters() -> None:
    dirty = "Hello\u200b\u200c world\x00\x07!"
    assert sanitize_text(dirty) == "Hello world!"


def test_sanitize_normalises_blank_lines_and_crlf() -> None:
    value = "line one\r\n\r\n\r\n\r\n\r\nline two"
    assert sanitize_text(value) == "line one\n\n\nline two"


@pytest.mark.parametrize("value", ["", "   ", "\u200b", "\x00"])
def test_sanitize_rejects_empty_payloads(value: str) -> None:
    with pytest.raises(ValidationError):
        sanitize_text(value)


def test_sanitize_rejects_non_text() -> None:
    with pytest.raises(ValidationError):
        sanitize_text(123)  # type: ignore[arg-type]


def test_sanitize_enforces_character_limit() -> None:
    with pytest.raises(ValidationError):
        sanitize_text("x" * 50, max_chars=10, field="message")
    assert sanitize_text("x" * 10, max_chars=10) == "x" * 10


def test_validate_email_normalises_and_rejects() -> None:
    assert validate_email("  Analyst@Example.COM ") == "analyst@example.com"
    for bad in ("not-an-email", "a@b", "a b@example.com", "@example.com"):
        with pytest.raises(ValidationError):
            validate_email(bad)


def test_validate_password_rules() -> None:
    assert validate_password("long-enough") == "long-enough"
    with pytest.raises(ValidationError):
        validate_password("short")
    with pytest.raises(ValidationError):
        validate_password("x" * 300)
    with pytest.raises(ValidationError):
        validate_password("        ")


def test_sliding_window_rate_limiter_allows_until_limit() -> None:
    limiter = SlidingWindowRateLimiter(limit=3, window_seconds=60)
    assert limiter.check("key") == (True, 0)
    assert limiter.check("key") == (True, 0)
    assert limiter.check("key") == (True, 0)
    allowed, retry_after = limiter.check("key")
    assert allowed is False
    assert retry_after >= 1
    # A different key has its own bucket.
    assert limiter.check("other")[0] is True
    limiter.reset()
    assert limiter.check("key") == (True, 0)


def test_sliding_window_rate_limiter_costs() -> None:
    limiter = SlidingWindowRateLimiter(limit=5, window_seconds=60)
    assert limiter.check("key", cost=4) == (True, 0)
    assert limiter.check("key", cost=2)[0] is False


def test_constant_time_compare() -> None:
    assert constant_time_compare("abc", "abc")
    assert not constant_time_compare("abc", "abd")
