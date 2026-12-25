"""Threat intelligence feeds center: health, history, KEV browser, and admin sync triggers."""

from __future__ import annotations

import asyncio
import math
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.deps import require_admin, require_analyst_or_admin
from app.db.session import SessionLocal, get_db
from app.models.entities import FeedSyncLog, KevEntry, User
from app.schemas.common import PaginatedResponse
from app.schemas.domain import FeedSyncLogOut, KevDetailOut
from app.services.audit_service import record_audit_log
from app.services.epss_service import sync_epss_for_known_cves
from app.services.kev_service import sync_cisa_kev

router = APIRouter(prefix="/feeds", tags=["feeds"])


def _run_kev_sync_bg() -> None:
    db = SessionLocal()
    try:
        asyncio.run(sync_cisa_kev(db))
    finally:
        db.close()


def _run_epss_sync_bg() -> None:
    db = SessionLocal()
    try:
        asyncio.run(sync_epss_for_known_cves(db))
    finally:
        db.close()


@router.get("/status")
def feeds_status(
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    kev_count = int(db.execute(select(func.count(KevEntry.cve_id))).scalar_one())
    feeds = []
    for feed_name in ("cisa_kev", "first_epss"):
        last = db.execute(
            select(FeedSyncLog)
            .where(FeedSyncLog.feed_name == feed_name)
            .order_by(FeedSyncLog.started_at.desc())
            .limit(1)
        ).scalar_one_or_none()
        feeds.append(
            {
                "feed_name": feed_name,
                "status": last.status if last else "never_synced",
                "records_processed": last.records_processed if last else 0,
                "error_message": last.error_message if last else None,
                "started_at": last.started_at.isoformat() if last else None,
                "completed_at": last.completed_at.isoformat()
                if last and last.completed_at
                else None,
            }
        )
    return {"kev_cache_count": kev_count, "feeds": feeds}


@router.get("/history", response_model=PaginatedResponse[FeedSyncLogOut])
def feed_sync_history(
    feed_name: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> PaginatedResponse[FeedSyncLogOut]:
    stmt = select(FeedSyncLog)
    count_stmt = select(func.count(FeedSyncLog.id))
    if feed_name:
        stmt = stmt.where(FeedSyncLog.feed_name == feed_name)
        count_stmt = count_stmt.where(FeedSyncLog.feed_name == feed_name)

    total = int(db.execute(count_stmt).scalar_one())
    rows = (
        db.execute(
            stmt.order_by(FeedSyncLog.started_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    pages = math.ceil(total / page_size) if total else 0
    return PaginatedResponse(
        items=[FeedSyncLogOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/kev", response_model=PaginatedResponse[KevDetailOut])
def browse_kev(
    search: str | None = Query(default=None, max_length=200),
    ransomware_only: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> PaginatedResponse[KevDetailOut]:
    stmt = select(KevEntry)
    count_stmt = select(func.count(KevEntry.cve_id))
    if ransomware_only:
        cond = KevEntry.known_ransomware_campaign_use.ilike("known")
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    if search and search.strip():
        like = f"%{search.strip()}%"
        cond = or_(
            KevEntry.cve_id.ilike(like),
            KevEntry.vendor_project.ilike(like),
            KevEntry.product.ilike(like),
            KevEntry.vulnerability_name.ilike(like),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = int(db.execute(count_stmt).scalar_one())
    rows = (
        db.execute(
            stmt.order_by(KevEntry.date_added.desc(), KevEntry.cve_id.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .scalars()
        .all()
    )
    pages = math.ceil(total / page_size) if total else 0
    return PaginatedResponse(
        items=[KevDetailOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.post("/sync/kev")
async def trigger_kev_sync(
    background_tasks: BackgroundTasks,
    wait: bool = Query(default=False),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, Any]:
    record_audit_log(
        db,
        user_id=admin.id,
        action="feed.sync_kev",
        resource_type="feed",
        resource_id="cisa_kev",
        details={"wait": wait},
        commit=True,
    )
    if wait:
        log = await sync_cisa_kev(db)
        return FeedSyncLogOut.model_validate(log).model_dump(mode="json")

    background_tasks.add_task(_run_kev_sync_bg)
    return {"status": "queued", "feed_name": "cisa_kev"}


@router.post("/sync/epss")
async def trigger_epss_sync(
    background_tasks: BackgroundTasks,
    wait: bool = Query(default=False),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict[str, Any]:
    record_audit_log(
        db,
        user_id=admin.id,
        action="feed.sync_epss",
        resource_type="feed",
        resource_id="first_epss",
        details={"wait": wait},
        commit=True,
    )
    if wait:
        log = await sync_epss_for_known_cves(db)
        return FeedSyncLogOut.model_validate(log).model_dump(mode="json")

    background_tasks.add_task(_run_epss_sync_bg)
    return {"status": "queued", "feed_name": "first_epss"}
