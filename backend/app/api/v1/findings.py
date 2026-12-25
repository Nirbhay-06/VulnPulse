"""Findings workbench endpoints: server-side search, filter, sort, pagination, triage."""

from __future__ import annotations

import json
import math
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import asc, case, desc, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.core.deps import require_analyst_or_admin
from app.core.errors import NotFoundError
from app.db.base import utcnow
from app.db.session import get_db
from app.models.entities import Component, Finding, KevEntry, Project, User, Vulnerability
from app.schemas.common import MessageResponse, PaginatedResponse
from app.schemas.domain import (
    BulkTriageRequest,
    FindingDetailOut,
    FindingOut,
    FindingUpdate,
    KevDetailOut,
)
from app.services.audit_service import record_audit_log

router = APIRouter(prefix="/findings", tags=["findings"])


def _serialize_finding(finding: Finding) -> FindingOut:
    vuln = finding.vulnerability
    comp = finding.component
    try:
        refs = json.loads(vuln.references_json) if vuln.references_json else []
    except json.JSONDecodeError:
        refs = []
    return FindingOut(
        id=finding.id,
        project_id=finding.project_id,
        project_name=finding.project.name if finding.project else "",
        scan_id=finding.scan_id,
        component_id=finding.component_id,
        ecosystem=comp.ecosystem,
        component_name=comp.name,
        component_version=comp.version,
        purl=comp.purl,
        source_file=comp.source_file,
        vulnerability_id=vuln.id,
        osv_id=vuln.osv_id,
        cve_id=vuln.cve_id,
        summary=vuln.summary,
        severity=vuln.severity,
        cvss_score=vuln.cvss_score,
        epss_score=vuln.epss_score,
        is_kev=vuln.is_kev,
        references=refs if isinstance(refs, list) else [],
        priority_tier=finding.priority_tier,  # type: ignore[arg-type]
        priority_reason=finding.priority_reason,
        triage_status=finding.triage_status,  # type: ignore[arg-type]
        triage_note=finding.triage_note,
        created_at=finding.created_at,
        updated_at=finding.updated_at,
    )


def _apply_finding_filters(
    stmt: Any,
    *,
    project_id: int | None,
    scan_id: int | None,
    priority_tier: str | None,
    triage_status: str | None,
    ecosystem: str | None,
    is_kev: bool | None,
    search: str | None,
) -> Any:
    if project_id is not None:
        stmt = stmt.where(Finding.project_id == project_id)
    if scan_id is not None:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if priority_tier:
        tiers = [t.strip().upper() for t in priority_tier.split(",") if t.strip()]
        if tiers:
            stmt = stmt.where(Finding.priority_tier.in_(tiers))
    if triage_status:
        statuses = [s.strip().lower() for s in triage_status.split(",") if s.strip()]
        if statuses:
            stmt = stmt.where(Finding.triage_status.in_(statuses))
    if ecosystem:
        stmt = stmt.where(Component.ecosystem.ilike(ecosystem.strip()))
    if is_kev is not None:
        stmt = stmt.where(Vulnerability.is_kev.is_(is_kev))
    if search and search.strip():
        like = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Vulnerability.osv_id.ilike(like),
                Vulnerability.cve_id.ilike(like),
                Vulnerability.summary.ilike(like),
                Component.name.ilike(like),
                Finding.priority_reason.ilike(like),
            )
        )
    return stmt


@router.get("", response_model=PaginatedResponse[FindingOut])
def list_findings(
    project_id: int | None = Query(default=None),
    scan_id: int | None = Query(default=None),
    priority_tier: str | None = Query(default=None),
    triage_status: str | None = Query(default=None),
    ecosystem: str | None = Query(default=None),
    is_kev: bool | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    sort_by: str = Query(default="priority"),
    sort_dir: str = Query(default="asc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> PaginatedResponse[FindingOut]:
    base_query = (
        select(Finding)
        .join(Component, Finding.component_id == Component.id)
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .join(Project, Finding.project_id == Project.id)
        .options(
            joinedload(Finding.component),
            joinedload(Finding.vulnerability),
            joinedload(Finding.project),
        )
    )
    count_query = (
        select(func.count(Finding.id))
        .join(Component, Finding.component_id == Component.id)
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
    )

    base_query = _apply_finding_filters(
        base_query,
        project_id=project_id,
        scan_id=scan_id,
        priority_tier=priority_tier,
        triage_status=triage_status,
        ecosystem=ecosystem,
        is_kev=is_kev,
        search=search,
    )
    count_query = _apply_finding_filters(
        count_query,
        project_id=project_id,
        scan_id=scan_id,
        priority_tier=priority_tier,
        triage_status=triage_status,
        ecosystem=ecosystem,
        is_kev=is_kev,
        search=search,
    )

    total = int(db.execute(count_query).scalar_one())

    tier_rank = case(
        (Finding.priority_tier == "P1", 1),
        (Finding.priority_tier == "P2", 2),
        (Finding.priority_tier == "P3", 3),
        else_=4,
    )
    order_map = {
        "priority": tier_rank,
        "epss": func.coalesce(Vulnerability.epss_score, -1.0),
        "cvss": func.coalesce(Vulnerability.cvss_score, -1.0),
        "component": Component.name,
        "status": Finding.triage_status,
        "created_at": Finding.created_at,
        "updated_at": Finding.updated_at,
    }
    col = order_map.get(sort_by, tier_rank)
    primary_order = asc(col) if sort_dir == "asc" else desc(col)

    rows = (
        db.execute(
            base_query.order_by(primary_order, Finding.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    pages = math.ceil(total / page_size) if total else 0
    return PaginatedResponse(
        items=[_serialize_finding(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/{finding_id}", response_model=FindingDetailOut)
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> FindingDetailOut:
    finding = db.execute(
        select(Finding)
        .where(Finding.id == finding_id)
        .options(
            joinedload(Finding.component),
            joinedload(Finding.vulnerability),
            joinedload(Finding.project),
        )
    ).scalar_one_or_none()
    if finding is None:
        raise NotFoundError("Finding not found.")

    base = _serialize_finding(finding)
    kev_row = (
        db.get(KevEntry, finding.vulnerability.cve_id.upper())
        if finding.vulnerability.cve_id
        else None
    )
    return FindingDetailOut(
        **base.model_dump(),
        kev_entry=KevDetailOut.model_validate(kev_row) if kev_row else None,
    )


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding_triage(
    finding_id: int,
    payload: FindingUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> FindingOut:
    finding = db.execute(
        select(Finding)
        .where(Finding.id == finding_id)
        .options(
            joinedload(Finding.component),
            joinedload(Finding.vulnerability),
            joinedload(Finding.project),
        )
    ).scalar_one_or_none()
    if finding is None:
        raise NotFoundError("Finding not found.")

    prev_status = finding.triage_status
    finding.triage_status = payload.triage_status
    finding.triage_note = payload.triage_note.strip()
    finding.updated_at = utcnow()
    record_audit_log(
        db,
        user_id=user.id,
        action="finding.triage",
        resource_type="finding",
        resource_id=finding.id,
        details={
            "previous_status": prev_status,
            "new_status": payload.triage_status,
            "has_note": bool(finding.triage_note),
        },
    )
    db.commit()
    db.refresh(finding)
    return _serialize_finding(finding)


@router.post("/bulk-triage", response_model=MessageResponse)
def bulk_triage_findings(
    payload: BulkTriageRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> MessageResponse:
    rows = (
        db.execute(select(Finding).where(Finding.id.in_(payload.finding_ids))).scalars().all()
    )
    if not rows:
        raise NotFoundError("No matching findings found.")

    now = utcnow()
    for finding in rows:
        finding.triage_status = payload.triage_status
        if payload.triage_note.strip():
            finding.triage_note = payload.triage_note.strip()
        finding.updated_at = now

    record_audit_log(
        db,
        user_id=user.id,
        action="finding.bulk_triage",
        resource_type="finding",
        resource_id=",".join(str(r.id) for r in rows[:20]),
        details={
            "count": len(rows),
            "new_status": payload.triage_status,
            "has_note": bool(payload.triage_note.strip()),
        },
    )
    db.commit()
    return MessageResponse(message=f"Updated {len(rows)} finding(s) to '{payload.triage_status}'.")
