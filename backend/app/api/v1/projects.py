"""Projects CRUD and summary metrics endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.deps import require_analyst_or_admin
from app.core.errors import NotFoundError
from app.db.session import get_db
from app.models.entities import Component, Finding, Project, Scan, User
from app.schemas.common import MessageResponse
from app.schemas.domain import ProjectCreate, ProjectOut, ProjectUpdate, TierCounts
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/projects", tags=["projects"])


def _build_project_out(db: Session, project: Project) -> ProjectOut:
    last_scan = db.execute(
        select(Scan)
        .where(Scan.project_id == project.id)
        .order_by(Scan.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()

    comp_count = db.execute(
        select(func.count(Component.id))
        .join(Scan, Component.scan_id == Scan.id)
        .where(Scan.project_id == project.id)
    ).scalar_one()

    tier_rows = db.execute(
        select(Finding.priority_tier, func.count(Finding.id))
        .where(Finding.project_id == project.id)
        .group_by(Finding.priority_tier)
    ).all()
    counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    total_findings = 0
    for tier, cnt in tier_rows:
        if tier in counts:
            counts[tier] = int(cnt)
        total_findings += int(cnt)

    return ProjectOut(
        id=project.id,
        name=project.name,
        description=project.description,
        owner_id=project.owner_id,
        is_archived=project.is_archived,
        created_at=project.created_at,
        updated_at=project.updated_at,
        component_count=int(comp_count),
        finding_count=total_findings,
        tier_counts=TierCounts(**counts),
        last_scan_id=last_scan.id if last_scan else None,
        last_scan_status=last_scan.status if last_scan else None,
        last_scan_at=last_scan.created_at if last_scan else None,
    )


@router.get("", response_model=list[ProjectOut])
def list_projects(
    include_archived: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=120),
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> list[ProjectOut]:
    stmt = select(Project)
    if not include_archived:
        stmt = stmt.where(Project.is_archived.is_(False))
    if search and search.strip():
        like = f"%{search.strip()}%"
        stmt = stmt.where(Project.name.ilike(like) | Project.description.ilike(like))
    projects = db.execute(stmt.order_by(Project.updated_at.desc())).scalars().all()
    return [_build_project_out(db, p) for p in projects]


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> ProjectOut:
    project = Project(
        name=payload.name.strip(),
        description=payload.description.strip(),
        owner_id=user.id,
        is_archived=False,
    )
    db.add(project)
    db.flush()
    record_audit_log(
        db,
        user_id=user.id,
        action="project.create",
        resource_type="project",
        resource_id=project.id,
        details={"name": project.name},
    )
    db.commit()
    db.refresh(project)
    return _build_project_out(db, project)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> ProjectOut:
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found.")
    return _build_project_out(db, project)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: int,
    payload: ProjectUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> ProjectOut:
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found.")

    changes: dict = {}
    if payload.name is not None:
        project.name = payload.name.strip()
        changes["name"] = project.name
    if payload.description is not None:
        project.description = payload.description.strip()
        changes["description"] = True
    if payload.is_archived is not None:
        project.is_archived = payload.is_archived
        changes["is_archived"] = project.is_archived

    record_audit_log(
        db,
        user_id=user.id,
        action="project.archive" if payload.is_archived else "project.update",
        resource_type="project",
        resource_id=project.id,
        details=changes,
    )
    db.commit()
    db.refresh(project)
    return _build_project_out(db, project)


@router.delete("/{project_id}", response_model=MessageResponse)
def delete_project(
    project_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> MessageResponse:
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found.")
    name = project.name
    db.delete(project)
    record_audit_log(
        db,
        user_id=user.id,
        action="project.delete",
        resource_type="project",
        resource_id=project_id,
        details={"name": name},
    )
    db.commit()
    return MessageResponse(message="Project deleted.")
