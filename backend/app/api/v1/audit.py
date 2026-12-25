"""Admin-only audit logs viewer endpoint."""

from __future__ import annotations

import json
import math

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.core.deps import require_admin
from app.db.session import get_db
from app.models.entities import AuditLog, User
from app.schemas.common import PaginatedResponse
from app.schemas.domain import AuditLogOut

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("", response_model=PaginatedResponse[AuditLogOut])
def list_audit_logs(
    action: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> PaginatedResponse[AuditLogOut]:
    stmt = select(AuditLog).options(joinedload(AuditLog.user))
    count_stmt = select(func.count(AuditLog.id))

    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
        count_stmt = count_stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type.strip())
        count_stmt = count_stmt.where(AuditLog.resource_type == resource_type.strip())
    if search and search.strip():
        like = f"%{search.strip()}%"
        cond = or_(
            AuditLog.action.ilike(like),
            AuditLog.resource_type.ilike(like),
            AuditLog.resource_id.ilike(like),
            AuditLog.details_json.ilike(like),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = int(db.execute(count_stmt).scalar_one())
    rows = (
        db.execute(
            stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )

    items = []
    for log in rows:
        try:
            details = json.loads(log.details_json) if log.details_json else {}
        except json.JSONDecodeError:
            details = {}
        items.append(
            AuditLogOut(
                id=log.id,
                user_id=log.user_id,
                user_email=log.user.email if log.user else None,
                action=log.action,
                resource_type=log.resource_type,
                resource_id=log.resource_id,
                details=details if isinstance(details, dict) else {},
                created_at=log.created_at,
            )
        )

    pages = math.ceil(total / page_size) if total else 0
    return PaginatedResponse(items=items, total=total, page=page, page_size=page_size, pages=pages)
