"""Account registration and authentication."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import User, utcnow
from ..security import (
    ValidationError,
    create_access_token,
    hash_password,
    validate_email,
    validate_password,
    verify_password,
)


class AuthError(Exception):
    """Authentication failure (safe to surface to clients)."""


def user_public(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() + "Z",
        "last_login_at": (user.last_login_at.isoformat() + "Z") if user.last_login_at else None,
    }


def _is_admin_email(email: str) -> bool:
    return email.lower() in {a.lower() for a in settings.admin_emails}


def create_user(
    db: Session,
    *,
    email: str,
    password: str,
    full_name: str = "",
    role: str | None = None,
    allow_role_escalation: bool = False,
) -> User:
    email = validate_email(email)
    validate_password(password)
    full_name = (full_name or "").strip()[:120]

    existing = db.scalar(select(User).where(func.lower(User.email) == email.lower()))
    if existing is not None:
        raise ValidationError("an account with this email already exists")

    assigned = "user"
    if role in {"admin", "user"} and (allow_role_escalation or _is_admin_email(email)):
        assigned = role
    elif _is_admin_email(email):
        assigned = "admin"

    user = User(
        email=email,
        full_name=full_name or email.split("@")[0],
        password_hash=hash_password(password),
        role=assigned,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def authenticate(db: Session, email: str, password: str) -> User:
    try:
        email = validate_email(email)
    except ValidationError as exc:
        raise AuthError("invalid email or password") from exc
    user = db.scalar(select(User).where(func.lower(User.email) == email.lower()))
    if user is None or not user.is_active:
        # Constant-ish time: still perform a hash verification on a dummy value.
        verify_password(password, "$2b$12$" + "x" * 53)
        raise AuthError("invalid email or password")
    if not verify_password(password, user.password_hash):
        raise AuthError("invalid email or password")
    user.last_login_at = utcnow()
    db.commit()
    db.refresh(user)
    return user


def token_for_user(user: User) -> dict:
    token = create_access_token(user.id, role=user.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": settings.access_token_minutes,
        "user": user_public(user),
    }


def change_password(db: Session, user: User, current_password: str, new_password: str) -> None:
    if not verify_password(current_password, user.password_hash):
        raise AuthError("current password is incorrect")
    validate_password(new_password)
    user.password_hash = hash_password(new_password)
    db.commit()


def get_user(db: Session, user_id: str) -> User | None:
    return db.get(User, user_id)
