"""Authentication, one-time first-run setup, and profile endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.deps import _extract_token, get_current_user, is_setup_needed
from app.core.errors import AppError, ForbiddenError, UnauthorizedError
from app.core.rate_limit import limiter
from app.core.security import (
    clear_session_cookie,
    create_access_token,
    decode_access_token,
    hash_password,
    needs_rehash,
    set_session_cookie,
    validate_password_strength,
    verify_password,
)
from app.db.session import get_db
from app.models.entities import User
from app.schemas.auth import (
    AuthStatusResponse,
    LoginRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    SetupRequest,
    TokenResponse,
    UserOut,
)
from app.schemas.common import MessageResponse
from app.services.audit_service import record_audit_log
from app.services.prioritizer import get_or_create_default_policy

router = APIRouter(tags=["auth"])
settings = get_settings()


@router.get("/auth/status", response_model=AuthStatusResponse)
def auth_status(request: Request, db: Session = Depends(get_db)) -> AuthStatusResponse:
    setup_needed = is_setup_needed(db)
    if setup_needed:
        return AuthStatusResponse(needs_setup=True, authenticated=False, user=None)

    token = _extract_token(request)
    if not token:
        return AuthStatusResponse(needs_setup=False, authenticated=False, user=None)

    try:
        payload = decode_access_token(token)
        user = db.get(User, int(payload["sub"]))
        if user is None or not user.is_active:
            return AuthStatusResponse(needs_setup=False, authenticated=False, user=None)
        return AuthStatusResponse(
            needs_setup=False, authenticated=True, user=UserOut.model_validate(user)
        )
    except Exception:
        return AuthStatusResponse(needs_setup=False, authenticated=False, user=None)


@router.post("/setup", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.rate_limit_auth)
def initial_setup(
    request: Request,
    response: Response,
    payload: SetupRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Create the initial admin account when the users table is empty. Locked afterwards (403)."""
    if not is_setup_needed(db):
        raise ForbiddenError("Initial setup has already been completed.")

    pw_error = validate_password_strength(payload.password)
    if pw_error:
        raise AppError(pw_error, status_code=status.HTTP_400_BAD_REQUEST, error_code="weak_password")

    user = User(
        email=payload.email.lower().strip(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="admin",
        is_active=True,
    )
    try:
        # Final guard before insert
        existing_count = db.execute(select(func.count(User.id))).scalar_one()
        if existing_count > 0:
            raise ForbiddenError("Initial setup has already been completed.")
        db.add(user)
        db.flush()
        record_audit_log(
            db,
            user_id=user.id,
            action="setup.complete",
            resource_type="user",
            resource_id=user.id,
            details={"email": user.email, "role": "admin"},
        )
        db.commit()
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise ForbiddenError("Initial setup has already been completed.") from exc

    # Ensure default active risk policy exists
    get_or_create_default_policy(db)

    token, expires_at = create_access_token(user.id, user.email, user.role)
    set_session_cookie(response, token)
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserOut.model_validate(user),
    )


@router.post("/auth/login", response_model=TokenResponse)
@limiter.limit(settings.rate_limit_auth)
def login(
    request: Request,
    response: Response,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    if is_setup_needed(db):
        raise AppError(
            "Initial setup is required before signing in.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="setup_required",
        )

    email = payload.email.lower().strip()
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            user_id=user.id if user else None,
            action="auth.login_failed",
            resource_type="user",
            resource_id=email,
            details={"email": email},
            commit=True,
        )
        raise UnauthorizedError("Invalid email or password.")

    if not user.is_active:
        raise UnauthorizedError("Your account has been deactivated.")

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    record_audit_log(
        db,
        user_id=user.id,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        details={"email": user.email},
    )
    db.commit()
    db.refresh(user)

    token, expires_at = create_access_token(user.id, user.email, user.role)
    set_session_cookie(response, token)
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserOut.model_validate(user),
    )


@router.post("/auth/logout", response_model=MessageResponse)
def logout(response: Response) -> MessageResponse:
    clear_session_cookie(response)
    return MessageResponse(message="Signed out successfully.")


@router.get("/auth/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(current_user)


@router.patch("/auth/me", response_model=UserOut)
def update_me(
    payload: ProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> UserOut:
    current_user.full_name = payload.full_name.strip()
    record_audit_log(
        db,
        user_id=current_user.id,
        action="auth.profile_update",
        resource_type="user",
        resource_id=current_user.id,
        details={"full_name": current_user.full_name},
    )
    db.commit()
    db.refresh(current_user)
    return UserOut.model_validate(current_user)


@router.post("/auth/change-password", response_model=MessageResponse)
def change_password(
    payload: PasswordChangeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> MessageResponse:
    if not verify_password(payload.current_password, current_user.password_hash):
        raise UnauthorizedError("Current password is incorrect.")
    pw_error = validate_password_strength(payload.new_password)
    if pw_error:
        raise AppError(pw_error, status_code=status.HTTP_400_BAD_REQUEST, error_code="weak_password")

    current_user.password_hash = hash_password(payload.new_password)
    record_audit_log(
        db,
        user_id=current_user.id,
        action="auth.password_change",
        resource_type="user",
        resource_id=current_user.id,
        details={},
    )
    db.commit()
    return MessageResponse(message="Password updated successfully.")
