"""Pydantic request/response models for the API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255, examples=["analyst@example.com"])
    password: str = Field(min_length=8, max_length=256, examples=["CorrectHorse42"])
    full_name: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class UserOut(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: str
    last_login_at: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut


class UrlScanRequest(BaseModel):
    url: str = Field(min_length=4, max_length=4096, examples=["http://paypal-secure-verify.top/login"])


class MessageScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    channel: Literal["sms"] = "sms"


class EmailScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000, description="Email body, optionally including the header block")
    subject: str | None = Field(default=None, max_length=400)
    sender: str | None = Field(default=None, max_length=400)


class ScanRequest(BaseModel):
    """Generic scan request used by the Streamlit client."""

    kind: Literal["url", "sms", "email"]
    content: str = Field(min_length=1, max_length=20000)
    subject: str | None = Field(default=None, max_length=400)
    sender: str | None = Field(default=None, max_length=400)


class FeedbackRequest(BaseModel):
    scan_id: str | None = None
    rating: int = Field(ge=1, le=5, default=4)
    verdict_correct: bool | None = None
    comment: str = Field(default="", max_length=2000)


class ThreatCreateRequest(BaseModel):
    indicator_type: Literal["domain", "url", "phone", "keyword"]
    value: str = Field(min_length=1, max_length=255)
    description: str = Field(default="", max_length=2000)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    source_name: str = Field(default="local-threat-db", max_length=80)
    is_active: bool = True


class UserUpdateRequest(BaseModel):
    role: Literal["user", "admin"] | None = None
    is_active: bool | None = None


class ReportRequest(BaseModel):
    kind: Literal["url", "sms", "email", "phone", "other"] = "other"
    content: str = Field(min_length=1, max_length=5000)
    description: str = Field(default="", max_length=2000)


class StatusUpdateRequest(BaseModel):
    status: str = Field(min_length=2, max_length=20)


class QuizSubmission(BaseModel):
    answers: dict[str, int] = Field(default_factory=dict)
