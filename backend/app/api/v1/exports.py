"""Report exports endpoint (CSV, JSON, SARIF v2.1.0)."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.deps import require_analyst_or_admin
from app.db.session import get_db
from app.models.entities import Finding, User
from app.services.audit_service import record_audit_log
from app.services.exporters.report_exporters import (
    export_findings_csv,
    export_findings_json,
    export_findings_sarif,
)

router = APIRouter(prefix="/exports", tags=["exports"])


@router.get("/findings")
def export_findings(
    format: Literal["csv", "json", "sarif"] = Query(default="json"),
    project_id: int | None = Query(default=None),
    scan_id: int | None = Query(default=None),
    priority_tier: str | None = Query(default=None),
    triage_status: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> Response:
    stmt = select(Finding).options(
        joinedload(Finding.component),
        joinedload(Finding.vulnerability),
        joinedload(Finding.project),
    )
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

    findings = db.execute(stmt.order_by(Finding.priority_tier.asc(), Finding.id.asc())).scalars().all()

    record_audit_log(
        db,
        user_id=user.id,
        action="export.findings",
        resource_type="export",
        resource_id=format,
        details={
            "format": format,
            "count": len(findings),
            "project_id": project_id,
            "scan_id": scan_id,
        },
        commit=True,
    )

    if format == "csv":
        body = export_findings_csv(findings)
        return Response(
            content=body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vulnpulse-findings.csv"'},
        )
    if format == "sarif":
        body = export_findings_sarif(findings)
        return Response(
            content=body,
            media_type="application/sarif+json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vulnpulse-findings.sarif"'},
        )
    body = export_findings_json(findings)
    return Response(
        content=body,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vulnpulse-findings.json"'},
    )
