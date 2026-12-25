"""Components / SBOM inventory explorer endpoint."""

from __future__ import annotations

import math

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.deps import require_analyst_or_admin
from app.db.session import get_db
from app.models.entities import Component, Finding, Project, Scan, User
from app.schemas.common import PaginatedResponse
from app.schemas.domain import ComponentOut

router = APIRouter(prefix="/components", tags=["components"])


@router.get("", response_model=PaginatedResponse[ComponentOut])
def list_components(
    project_id: int | None = Query(default=None),
    scan_id: int | None = Query(default=None),
    ecosystem: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> PaginatedResponse[ComponentOut]:
    finding_counts = (
        select(Finding.component_id, func.count(Finding.id).label("finding_count"))
        .group_by(Finding.component_id)
        .subquery()
    )

    stmt = (
        select(
            Component,
            Scan.project_id,
            Project.name.label("project_name"),
            func.coalesce(finding_counts.c.finding_count, 0).label("finding_count"),
        )
        .join(Scan, Component.scan_id == Scan.id)
        .join(Project, Scan.project_id == Project.id)
        .outerjoin(finding_counts, Component.id == finding_counts.c.component_id)
    )
    count_stmt = select(func.count(Component.id)).join(Scan, Component.scan_id == Scan.id)

    if project_id is not None:
        stmt = stmt.where(Scan.project_id == project_id)
        count_stmt = count_stmt.where(Scan.project_id == project_id)
    if scan_id is not None:
        stmt = stmt.where(Component.scan_id == scan_id)
        count_stmt = count_stmt.where(Component.scan_id == scan_id)
    if ecosystem and ecosystem.strip():
        stmt = stmt.where(Component.ecosystem.ilike(ecosystem.strip()))
        count_stmt = count_stmt.where(Component.ecosystem.ilike(ecosystem.strip()))
    if search and search.strip():
        like = f"%{search.strip()}%"
        cond = or_(
            Component.name.ilike(like),
            Component.version.ilike(like),
            Component.purl.ilike(like),
            Component.source_file.ilike(like),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = int(db.execute(count_stmt).scalar_one())
    rows = db.execute(
        stmt.order_by(func.coalesce(finding_counts.c.finding_count, 0).desc(), Component.name.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    items = [
        ComponentOut(
            id=comp.id,
            scan_id=comp.scan_id,
            project_id=proj_id,
            project_name=proj_name,
            ecosystem=comp.ecosystem,
            name=comp.name,
            version=comp.version,
            purl=comp.purl,
            source_file=comp.source_file,
            finding_count=int(fcount),
        )
        for comp, proj_id, proj_name, fcount in rows
    ]
    pages = math.ceil(total / page_size) if total else 0
    return PaginatedResponse(items=items, total=total, page=page, page_size=page_size, pages=pages)
