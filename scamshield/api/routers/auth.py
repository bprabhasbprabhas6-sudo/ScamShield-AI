"""Authentication endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from ...deps import CurrentUser, DbSession, client_ip
from ...schemas import ChangePasswordRequest, LoginRequest, RegisterRequest, TokenResponse, UserOut
from ...security import ValidationError, auth_limiter
from ...services.auth_service import (
    AuthError,
    authenticate,
    change_password,
    create_user,
    token_for_user,
    user_public,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


def _check_rate(request: Request, action: str) -> None:
    allowed, retry_after = auth_limiter.check(f"{action}:{client_ip(request)}")
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many attempts. Please wait a minute and try again.",
            headers={"Retry-After": str(retry_after)},
        )


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: DbSession) -> dict:
    _check_rate(request, "register")
    try:
        user = create_user(db, email=payload.email, password=payload.password, full_name=payload.full_name)
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    return token_for_user(user)


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: DbSession) -> dict:
    _check_rate(request, "login")
    try:
        user = authenticate(db, payload.email, payload.password)
    except AuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    return token_for_user(user)


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser) -> dict:
    return user_public(user)


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
def update_password(payload: ChangePasswordRequest, user: CurrentUser, db: DbSession) -> None:
    try:
        change_password(db, user, payload.current_password, payload.new_password)
    except (AuthError, ValidationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
