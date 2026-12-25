"""Deterministic P1–P4 vulnerability risk prioritizer."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.db.base import utcnow
from app.models.entities import Finding, RiskPolicy


@dataclass(frozen=True)
class PolicyConfig:
    p1_epss_threshold: float = 0.70
    p2_epss_threshold: float = 0.30
    p1_cvss_threshold: float = 9.0
    p2_cvss_threshold: float = 7.0
    kev_auto_p1: bool = True


@dataclass(frozen=True)
class PriorityResult:
    tier: str  # P1 | P2 | P3 | P4
    reason: str


def prioritize_finding(
    *,
    is_kev: bool,
    epss_score: float | None,
    cvss_score: float | None,
    severity: str | None,
    policy: PolicyConfig,
) -> PriorityResult:
    """Deterministically bucket a vulnerability finding into P1–P4 with explanation."""
    sev = (severity or "UNKNOWN").upper()
    epss_text = f"{epss_score:.2f}" if epss_score is not None else "N/A"
    cvss_text = f"{cvss_score:.1f}" if cvss_score is not None else "N/A"

    # P1: Active exploitation (CISA KEV), very high EPSS, or critical CVSS
    if is_kev and policy.kev_auto_p1:
        if epss_score is not None:
            return PriorityResult(
                tier="P1",
                reason=f"P1: Listed in CISA KEV with EPSS {epss_text}",
            )
        return PriorityResult(
            tier="P1",
            reason="P1: Listed in CISA KEV (active exploitation confirmed; EPSS N/A)",
        )

    if epss_score is not None and epss_score >= policy.p1_epss_threshold:
        return PriorityResult(
            tier="P1",
            reason=f"P1: High exploit probability (EPSS {epss_text} >= {policy.p1_epss_threshold:.2f})",
        )

    if cvss_score is not None and cvss_score >= policy.p1_cvss_threshold:
        return PriorityResult(
            tier="P1",
            reason=f"P1: Critical CVSS score ({cvss_text} >= {policy.p1_cvss_threshold:.1f})",
        )

    # P2: Elevated EPSS or High CVSS / advisory severity
    if epss_score is not None and epss_score >= policy.p2_epss_threshold:
        return PriorityResult(
            tier="P2",
            reason=f"P2: Elevated exploit probability (EPSS {epss_text} >= {policy.p2_epss_threshold:.2f})",
        )

    if cvss_score is not None and cvss_score >= policy.p2_cvss_threshold:
        return PriorityResult(
            tier="P2",
            reason=f"P2: High CVSS score ({cvss_text} >= {policy.p2_cvss_threshold:.1f})",
        )

    if sev in {"CRITICAL", "HIGH"} and cvss_score is None:
        return PriorityResult(
            tier="P2",
            reason=f"P2: Advisory rated {sev} (CVSS N/A, EPSS {epss_text})",
        )

    # P3: Moderate risk
    if cvss_score is not None and cvss_score >= 4.0:
        return PriorityResult(
            tier="P3",
            reason=f"P3: Moderate risk (CVSS {cvss_text}, EPSS {epss_text})",
        )

    if sev in {"MODERATE", "MEDIUM"}:
        return PriorityResult(
            tier="P3",
            reason=f"P3: Moderate advisory severity (EPSS {epss_text})",
        )

    # P4: Low / backlog
    return PriorityResult(
        tier="P4",
        reason=f"P4: Low risk / backlog (CVSS {cvss_text}, EPSS {epss_text})",
    )


def policy_to_config(policy: RiskPolicy) -> PolicyConfig:
    return PolicyConfig(
        p1_epss_threshold=policy.p1_epss_threshold,
        p2_epss_threshold=policy.p2_epss_threshold,
        p1_cvss_threshold=policy.p1_cvss_threshold,
        p2_cvss_threshold=policy.p2_cvss_threshold,
        kev_auto_p1=policy.kev_auto_p1,
    )


def get_or_create_default_policy(db: Session) -> RiskPolicy:
    """Return the active RiskPolicy, creating the default one if none exists."""
    active = db.execute(
        select(RiskPolicy).where(RiskPolicy.is_active.is_(True)).limit(1)
    ).scalar_one_or_none()
    if active is not None:
        return active

    first = db.execute(select(RiskPolicy).order_by(RiskPolicy.id.asc()).limit(1)).scalar_one_or_none()
    if first is not None:
        first.is_active = True
        db.commit()
        db.refresh(first)
        return first

    default_policy = RiskPolicy(
        name="Default Risk-Based Policy",
        is_active=True,
        p1_epss_threshold=0.70,
        p2_epss_threshold=0.30,
        p1_cvss_threshold=9.0,
        p2_cvss_threshold=7.0,
        kev_auto_p1=True,
        updated_at=utcnow(),
    )
    db.add(default_policy)
    db.commit()
    db.refresh(default_policy)
    return default_policy


def reprioritize_all_findings(db: Session, policy: RiskPolicy) -> int:
    """Re-score and update every persisted finding using the supplied policy."""
    cfg = policy_to_config(policy)
    findings = (
        db.execute(select(Finding).options(joinedload(Finding.vulnerability))).scalars().all()
    )
    updated = 0
    now = utcnow()
    for finding in findings:
        vuln = finding.vulnerability
        result = prioritize_finding(
            is_kev=vuln.is_kev,
            epss_score=vuln.epss_score,
            cvss_score=vuln.cvss_score,
            severity=vuln.severity,
            policy=cfg,
        )
        if finding.priority_tier != result.tier or finding.priority_reason != result.reason:
            finding.priority_tier = result.tier
            finding.priority_reason = result.reason
            finding.updated_at = now
            updated += 1
    db.commit()
    return updated
