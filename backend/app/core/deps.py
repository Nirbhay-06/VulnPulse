"""FastAPI authentication and RBAC dependencies."""

from __future__ import annotations

from collections.abc import Callable

import jwt
from fastapi import Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.security import decode_access_token
from app.db.session import get_db
from app.models.entities import User


def is_setup_needed(db: Session) -> bool:
    """Return True when no users exist yet (one-time /setup flow is unlocked)."""
    count = db.execute(select(func.count(User.id))).scalar_one()
    return count == 0


def _extract_token(request: Request) -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header.removeprefix("Bearer ").strip()
        if token:
            return token
    settings = get_settings()
    cookie_token = request.cookies.get(settings.cookie_name)
    return cookie_token or None


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Resolve and validate the authenticated user from cookie or Bearer JWT."""
    token = _extract_token(request)
    if not token:
        raise UnauthorizedError("Authentication required.")

    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise UnauthorizedError("Invalid or expired session token.") from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise UnauthorizedError("Account is inactive or no longer exists.")
    return user


def require_roles(*allowed_roles: str) -> Callable[..., User]:
    """Dependency factory enforcing server-side RBAC."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise ForbiddenError("You do not have permission to perform this action.")
        return current_user

    return _checker


require_admin = require_roles("admin")
require_analyst_or_admin = require_roles("admin", "analyst")
