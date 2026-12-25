"""Admin-only user management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.deps import require_admin
from app.core.errors import AppError, ConflictError, NotFoundError
from app.core.security import hash_password, validate_password_strength
from app.db.session import get_db
from app.models.entities import User
from app.schemas.auth import UserCreateRequest, UserOut, UserUpdateRequest
from app.schemas.common import MessageResponse
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> list[UserOut]:
    users = db.execute(select(User).order_by(User.created_at.asc())).scalars().all()
    return [UserOut.model_validate(u) for u in users]


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> UserOut:
    email = payload.email.lower().strip()
    existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if existing is not None:
        raise ConflictError("A user with this email already exists.")

    pw_error = validate_password_strength(payload.password)
    if pw_error:
        raise AppError(pw_error, status_code=status.HTTP_400_BAD_REQUEST, error_code="weak_password")

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit_log(
        db,
        user_id=admin.id,
        action="user.create",
        resource_type="user",
        resource_id=user.id,
        details={"email": user.email, "role": user.role},
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> UserOut:
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("User not found.")

    if user.id == admin.id and payload.is_active is False:
        raise AppError("You cannot deactivate your own account.")
    if user.id == admin.id and payload.role is not None and payload.role != "admin":
        raise AppError("You cannot remove your own admin role.")

    changed: dict = {}
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
        changed["full_name"] = user.full_name
    if payload.role is not None:
        user.role = payload.role
        changed["role"] = user.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
        changed["is_active"] = user.is_active
    if payload.new_password is not None:
        pw_error = validate_password_strength(payload.new_password)
        if pw_error:
            raise AppError(pw_error, status_code=status.HTTP_400_BAD_REQUEST, error_code="weak_password")
        user.password_hash = hash_password(payload.new_password)
        changed["password_reset"] = True

    record_audit_log(
        db,
        user_id=admin.id,
        action="user.update",
        resource_type="user",
        resource_id=user.id,
        details=changed,
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.delete("/{user_id}", response_model=MessageResponse)
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> MessageResponse:
    if user_id == admin.id:
        raise AppError("You cannot delete your own account.")
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("User not found.")
    email = user.email
    db.delete(user)
    record_audit_log(
        db,
        user_id=admin.id,
        action="user.delete",
        resource_type="user",
        resource_id=user_id,
        details={"email": email},
    )
    db.commit()
    return MessageResponse(message="User deleted.")
