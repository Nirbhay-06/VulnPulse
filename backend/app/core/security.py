"""Security primitives: Argon2id hashing, JWT sessions, path guard."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Response

from app.core.config import get_settings

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"\d")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _ph.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _ph.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, TypeError, ValueError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Check whether an Argon2id hash should be upgraded."""
    try:
        return _ph.check_needs_rehash(password_hash)
    except (InvalidHashError, ValueError):
        return False


def validate_password_strength(password: str) -> str | None:
    """Return an error message if password violates baseline policy, else None."""
    if len(password) < 10:
        return "Password must be at least 10 characters long."
    if not _UPPER_RE.search(password):
        return "Password must include at least one uppercase letter."
    if not _LOWER_RE.search(password):
        return "Password must include at least one lowercase letter."
    if not _DIGIT_RE.search(password):
        return "Password must include at least one digit."
    return None


def create_access_token(user_id: int, email: str, role: str) -> tuple[str, datetime]:
    """Create a signed JWT access token and return (token, expires_at)."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.jwt_expire_minutes)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
        "iss": settings.app_name,
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return token, expires_at


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate signature, expiry, and issuer of a JWT."""
    settings = get_settings()
    return jwt.decode(
        token,
        settings.secret_key,
        algorithms=[settings.jwt_algorithm],
        issuer=settings.app_name,
        options={"require": ["sub", "exp", "iat", "role"]},
    )


def set_session_cookie(response: Response, token: str) -> None:
    """Set HttpOnly session cookie on the response."""
    settings = get_settings()
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        max_age=settings.jwt_expire_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,  # type: ignore[arg-type]
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    """Clear the session cookie."""
    settings = get_settings()
    response.delete_cookie(
        key=settings.cookie_name,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,  # type: ignore[arg-type]
        path="/",
    )


def resolve_safe_scan_path(raw_path: str, allowed_root: Path | None = None) -> Path:
    """Resolve a user-supplied path and ensure it stays within SCAN_ALLOWED_ROOT.

    Raises ValueError if the path escapes allowed_root, contains NUL bytes, or
    does not exist.
    """
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid scan path.")

    settings = get_settings()
    root = (allowed_root or settings.resolved_scan_root).resolve()
    root.mkdir(parents=True, exist_ok=True)

    candidate = Path(raw_path)
    resolved = (root / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()

    if not resolved.is_relative_to(root):
        raise ValueError("Path traversal blocked: path must be inside SCAN_ALLOWED_ROOT.")

    if not resolved.exists():
        raise ValueError("Target path does not exist inside SCAN_ALLOWED_ROOT.")

    return resolved
