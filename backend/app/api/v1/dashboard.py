"""Executive dashboard aggregation endpoint."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.core.deps import require_analyst_or_admin
from app.db.session import get_db
from app.models.entities import (
    Component,
    FeedSyncLog,
    Finding,
    KevEntry,
    Project,
    Scan,
    User,
    Vulnerability,
)
from app.services.scanners.cli_scanners import detect_cli_scanners

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
def dashboard_summary(
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    total_projects = db.execute(
        select(func.count(Project.id)).where(Project.is_archived.is_(False))
    ).scalar_one()
    total_components = db.execute(select(func.count(Component.id))).scalar_one()
    total_scans = db.execute(select(func.count(Scan.id))).scalar_one()
    total_findings = db.execute(select(func.count(Finding.id))).scalar_one()

    tier_rows = db.execute(
        select(Finding.priority_tier, func.count(Finding.id)).group_by(Finding.priority_tier)
    ).all()
    tier_counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for tier, count in tier_rows:
        if tier in tier_counts:
            tier_counts[tier] = int(count)

    open_counts_rows = db.execute(
        select(Finding.priority_tier, func.count(Finding.id))
        .where(Finding.triage_status.in_(["open", "in_progress"]))
        .group_by(Finding.priority_tier)
    ).all()
    open_tier_counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for tier, count in open_counts_rows:
        if tier in open_tier_counts:
            open_tier_counts[tier] = int(count)

    kev_findings = db.execute(
        select(func.count(Finding.id))
        .join(Vulnerability, Finding.vulnerability_id == Vulnerability.id)
        .where(Vulnerability.is_kev.is_(True))
    ).scalar_one()

    actionable = tier_counts["P1"] + tier_counts["P2"]
    noise_reduction_pct = (
        round(((total_findings - actionable) / total_findings) * 100, 1)
        if total_findings > 0
        else 0.0
    )

    recent_scans_rows = (
        db.execute(
            select(Scan)
            .options(joinedload(Scan.project))
            .order_by(Scan.created_at.desc())
            .limit(8)
        )
        .scalars()
        .all()
    )
    recent_scans = [
        {
            "id": s.id,
            "project_id": s.project_id,
            "project_name": s.project.name if s.project else "",
            "source_type": s.source_type,
            "source_ref": s.source_ref,
            "status": s.status,
            "component_count": s.component_count,
            "finding_count": s.finding_count,
            "created_at": s.created_at.isoformat(),
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        }
        for s in recent_scans_rows
    ]

    # Noise reduction trend per recent scan (oldest -> newest)
    chart_series = []
    for s in reversed(recent_scans_rows):
        p1p2 = db.execute(
            select(func.count(Finding.id)).where(
                Finding.scan_id == s.id, Finding.priority_tier.in_(["P1", "P2"])
            )
        ).scalar_one()
        chart_series.append(
            {
                "label": f"#{s.id} {(s.project.name if s.project else '')[:12]}".strip(),
                "raw_findings": s.finding_count,
                "actionable_p1_p2": int(p1p2),
            }
        )

    kev_cache_count = db.execute(select(func.count(KevEntry.cve_id))).scalar_one()
    feed_health = []
    for feed_name in ("cisa_kev", "first_epss"):
        last = db.execute(
            select(FeedSyncLog)
            .where(FeedSyncLog.feed_name == feed_name)
            .order_by(FeedSyncLog.started_at.desc())
            .limit(1)
        ).scalar_one_or_none()
        feed_health.append(
            {
                "feed_name": feed_name,
                "status": last.status if last else "never_synced",
                "records_processed": last.records_processed if last else 0,
                "last_synced_at": last.completed_at.isoformat()
                if last and last.completed_at
                else None,
                "error_message": last.error_message if last else None,
            }
        )

    scanners = [s.to_dict() for s in detect_cli_scanners().values()]

    return {
        "kpis": {
            "total_projects": int(total_projects),
            "total_components": int(total_components),
            "total_scans": int(total_scans),
            "total_findings": int(total_findings),
            "actionable_p1_p2": actionable,
            "kev_findings": int(kev_findings),
            "noise_reduction_pct": noise_reduction_pct,
            "kev_cache_count": int(kev_cache_count),
        },
        "tier_counts": tier_counts,
        "open_tier_counts": open_tier_counts,
        "noise_reduction_series": chart_series,
        "recent_scans": recent_scans,
        "feed_health": feed_health,
        "cli_scanners": scanners,
    }
