"""Audit logging service for sensitive operations."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models.entities import AuditLog

_SENSITIVE_KEYS = frozenset(
    {"password", "new_password", "current_password", "password_hash", "token", "secret"}
)


def _scrub(details: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, val in details.items():
        if key.lower() in _SENSITIVE_KEYS:
            cleaned[key] = "[REDACTED]"
        else:
            cleaned[key] = val
    return cleaned


def record_audit_log(
    db: Session,
    *,
    user_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str | int = "",
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog:
    """Persist an audit trail entry without ever storing secrets."""
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details_json=json.dumps(_scrub(details or {}), default=str),
        created_at=utcnow(),
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry
