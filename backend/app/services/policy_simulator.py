"""Non-mutating Risk Policy impact simulator."""

from __future__ import annotations

from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.models.entities import Finding
from app.services.prioritizer import PolicyConfig, prioritize_finding

TIERS = ("P1", "P2", "P3", "P4")


def simulate_policy_impact(
    db: Session,
    candidate: PolicyConfig,
    *,
    project_id: int | None = None,
    sample_limit: int = 25,
) -> dict[str, Any]:
    """Preview how candidate thresholds re-bucket existing findings without mutating DB."""
    stmt = select(Finding).options(
        joinedload(Finding.vulnerability),
        joinedload(Finding.component),
    )
    if project_id is not None:
        stmt = stmt.where(Finding.project_id == project_id)

    findings = db.execute(stmt).scalars().all()
    before_counts: Counter[str] = Counter({t: 0 for t in TIERS})
    after_counts: Counter[str] = Counter({t: 0 for t in TIERS})
    transitions: Counter[str] = Counter()
    sample_changes: list[dict[str, Any]] = []

    for finding in findings:
        vuln = finding.vulnerability
        comp = finding.component
        before_tier = finding.priority_tier if finding.priority_tier in TIERS else "P4"
        result = prioritize_finding(
            is_kev=vuln.is_kev,
            epss_score=vuln.epss_score,
            cvss_score=vuln.cvss_score,
            severity=vuln.severity,
            policy=candidate,
        )
        before_counts[before_tier] += 1
        after_counts[result.tier] += 1
        if before_tier != result.tier:
            key = f"{before_tier} -> {result.tier}"
            transitions[key] += 1
            if len(sample_changes) < sample_limit:
                sample_changes.append(
                    {
                        "finding_id": finding.id,
                        "component": f"{comp.name}@{comp.version}" if comp.version else comp.name,
                        "vulnerability_id": vuln.cve_id or vuln.osv_id,
                        "before_tier": before_tier,
                        "after_tier": result.tier,
                        "after_reason": result.reason,
                    }
                )

    total = len(findings)
    changed = sum(transitions.values())
    return {
        "total_findings": total,
        "changed_count": changed,
        "before_counts": {t: before_counts[t] for t in TIERS},
        "after_counts": {t: after_counts[t] for t in TIERS},
        "deltas": {t: after_counts[t] - before_counts[t] for t in TIERS},
        "transitions": [
            {"transition": k, "count": v}
            for k, v in sorted(transitions.items(), key=lambda item: (-item[1], item[0]))
        ],
        "sample_changes": sample_changes,
    }
