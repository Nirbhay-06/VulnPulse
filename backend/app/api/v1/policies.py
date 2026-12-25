"""Risk policies management and non-mutating impact simulator endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.deps import require_admin, require_analyst_or_admin
from app.core.errors import AppError, ConflictError, NotFoundError
from app.db.base import utcnow
from app.db.session import get_db
from app.models.entities import RiskPolicy, User
from app.schemas.domain import (
    RiskPolicyCreate,
    RiskPolicyOut,
    RiskPolicySimulateRequest,
    RiskPolicyUpdate,
)
from app.services.audit_service import record_audit_log
from app.services.policy_simulator import simulate_policy_impact
from app.services.prioritizer import (
    PolicyConfig,
    get_or_create_default_policy,
    reprioritize_all_findings,
)

router = APIRouter(prefix="/policies", tags=["policies"])


@router.get("", response_model=list[RiskPolicyOut])
def list_policies(
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> list[RiskPolicyOut]:
    get_or_create_default_policy(db)
    policies = db.execute(select(RiskPolicy).order_by(RiskPolicy.id.asc())).scalars().all()
    return [RiskPolicyOut.model_validate(p) for p in policies]


@router.get("/active", response_model=RiskPolicyOut)
def get_active_policy(
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> RiskPolicyOut:
    policy = get_or_create_default_policy(db)
    return RiskPolicyOut.model_validate(policy)


@router.post("", response_model=RiskPolicyOut, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: RiskPolicyCreate,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> RiskPolicyOut:
    existing = db.execute(
        select(RiskPolicy).where(RiskPolicy.name == payload.name.strip())
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError("A risk policy with this name already exists.")

    if payload.activate:
        db.execute(update(RiskPolicy).values(is_active=False))

    policy = RiskPolicy(
        name=payload.name.strip(),
        is_active=payload.activate,
        p1_epss_threshold=payload.p1_epss_threshold,
        p2_epss_threshold=payload.p2_epss_threshold,
        p1_cvss_threshold=payload.p1_cvss_threshold,
        p2_cvss_threshold=payload.p2_cvss_threshold,
        kev_auto_p1=payload.kev_auto_p1,
        updated_by=admin.id,
        updated_at=utcnow(),
    )
    db.add(policy)
    db.flush()
    record_audit_log(
        db,
        user_id=admin.id,
        action="policy.create",
        resource_type="risk_policy",
        resource_id=policy.id,
        details={"name": policy.name, "activated": payload.activate},
    )
    db.commit()
    db.refresh(policy)

    if payload.activate:
        reprioritize_all_findings(db, policy)
    return RiskPolicyOut.model_validate(policy)


@router.patch("/{policy_id}", response_model=RiskPolicyOut)
def update_policy(
    policy_id: int,
    payload: RiskPolicyUpdate,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> RiskPolicyOut:
    policy = db.get(RiskPolicy, policy_id)
    if policy is None:
        raise NotFoundError("Risk policy not found.")

    if payload.name is not None:
        policy.name = payload.name.strip()
    if payload.p1_epss_threshold is not None:
        policy.p1_epss_threshold = payload.p1_epss_threshold
    if payload.p2_epss_threshold is not None:
        policy.p2_epss_threshold = payload.p2_epss_threshold
    if payload.p1_cvss_threshold is not None:
        policy.p1_cvss_threshold = payload.p1_cvss_threshold
    if payload.p2_cvss_threshold is not None:
        policy.p2_cvss_threshold = payload.p2_cvss_threshold
    if payload.kev_auto_p1 is not None:
        policy.kev_auto_p1 = payload.kev_auto_p1

    if policy.p2_epss_threshold > policy.p1_epss_threshold:
        raise AppError("p2_epss_threshold must be less than or equal to p1_epss_threshold.")
    if policy.p2_cvss_threshold > policy.p1_cvss_threshold:
        raise AppError("p2_cvss_threshold must be less than or equal to p1_cvss_threshold.")

    policy.updated_by = admin.id
    policy.updated_at = utcnow()
    record_audit_log(
        db,
        user_id=admin.id,
        action="policy.update",
        resource_type="risk_policy",
        resource_id=policy.id,
        details={
            "name": policy.name,
            "p1_epss": policy.p1_epss_threshold,
            "p2_epss": policy.p2_epss_threshold,
            "p1_cvss": policy.p1_cvss_threshold,
            "p2_cvss": policy.p2_cvss_threshold,
            "kev_auto_p1": policy.kev_auto_p1,
        },
    )
    db.commit()
    db.refresh(policy)

    if policy.is_active and payload.reprioritize:
        reprioritize_all_findings(db, policy)
    return RiskPolicyOut.model_validate(policy)


@router.post("/{policy_id}/activate", response_model=RiskPolicyOut)
def activate_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> RiskPolicyOut:
    policy = db.get(RiskPolicy, policy_id)
    if policy is None:
        raise NotFoundError("Risk policy not found.")

    db.execute(update(RiskPolicy).values(is_active=False))
    policy.is_active = True
    policy.updated_by = admin.id
    policy.updated_at = utcnow()
    record_audit_log(
        db,
        user_id=admin.id,
        action="policy.activate",
        resource_type="risk_policy",
        resource_id=policy.id,
        details={"name": policy.name},
    )
    db.commit()
    db.refresh(policy)

    reprioritize_all_findings(db, policy)
    return RiskPolicyOut.model_validate(policy)


@router.post("/simulate")
def simulate_policy(
    payload: RiskPolicySimulateRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    """Run a non-mutating simulation comparing current tiers vs candidate thresholds."""
    candidate = PolicyConfig(
        p1_epss_threshold=payload.p1_epss_threshold,
        p2_epss_threshold=payload.p2_epss_threshold,
        p1_cvss_threshold=payload.p1_cvss_threshold,
        p2_cvss_threshold=payload.p2_cvss_threshold,
        kev_auto_p1=payload.kev_auto_p1,
    )
    return simulate_policy_impact(db, candidate, project_id=payload.project_id)
