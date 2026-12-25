"""CISA Known Exploited Vulnerabilities (KEV) feed synchronization service."""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models.entities import FeedSyncLog, KevEntry, Vulnerability
from app.services.http_utils import request_with_retry

logger = get_logger("vulnpulse.services.kev")


def upsert_kev_payload(db: Session, payload: dict[str, Any]) -> int:
    """Upsert parsed CISA KEV catalog JSON into kev_entries and sync vulnerability flags."""
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Invalid KEV payload: missing 'vulnerabilities' list.")

    now = utcnow()
    existing_map = {
        row.cve_id: row for row in db.execute(select(KevEntry)).scalars().all()
    }
    processed = 0
    seen_cves: set[str] = set()

    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID", "")).strip().upper()
        if not cve_id or cve_id in seen_cves:
            continue
        seen_cves.add(cve_id)

        entry = existing_map.get(cve_id)
        if entry is None:
            entry = KevEntry(
                cve_id=cve_id,
                vendor_project=str(item.get("vendorProject", ""))[:255],
                product=str(item.get("product", ""))[:255],
                vulnerability_name=str(item.get("vulnerabilityName", ""))[:512],
                date_added=str(item.get("dateAdded", ""))[:32],
                due_date=str(item.get("dueDate", ""))[:32],
                short_description=str(item.get("shortDescription", "")),
                known_ransomware_campaign_use=str(
                    item.get("knownRansomwareCampaignUse", "Unknown")
                )[:64],
                synced_at=now,
            )
            db.add(entry)
            existing_map[cve_id] = entry
        else:
            entry.vendor_project = str(item.get("vendorProject", ""))[:255]
            entry.product = str(item.get("product", ""))[:255]
            entry.vulnerability_name = str(item.get("vulnerabilityName", ""))[:512]
            entry.date_added = str(item.get("dateAdded", ""))[:32]
            entry.due_date = str(item.get("dueDate", ""))[:32]
            entry.short_description = str(item.get("shortDescription", ""))
            entry.known_ransomware_campaign_use = str(
                item.get("knownRansomwareCampaignUse", "Unknown")
            )[:64]
            entry.synced_at = now
        processed += 1

    db.flush()

    if seen_cves:
        # Mark matching vulnerabilities as KEV (chunked for SQLite parameter limits)
        cve_list = list(seen_cves)
        for i in range(0, len(cve_list), 500):
            chunk = cve_list[i : i + 500]
            db.execute(
                update(Vulnerability)
                .where(Vulnerability.cve_id.in_(chunk))
                .values(is_kev=True, updated_at=now)
            )

    return processed


def is_cve_in_kev_cache(db: Session, cve_id: str | None) -> bool:
    """Check whether a CVE exists in the local kev_entries cache."""
    if not cve_id:
        return False
    return db.get(KevEntry, cve_id.strip().upper()) is not None


def get_cached_kev_set(db: Session, cve_ids: set[str]) -> set[str]:
    """Return subset of CVE IDs present in local kev_entries cache."""
    normalized = [c.strip().upper() for c in cve_ids if c]
    if not normalized:
        return set()
    found: set[str] = set()
    for i in range(0, len(normalized), 500):
        chunk = normalized[i : i + 500]
        rows = db.execute(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(chunk))).scalars().all()
        found.update(rows)
    return found


async def sync_cisa_kev(db: Session, *, client: httpx.AsyncClient | None = None) -> FeedSyncLog:
    """Download CISA KEV catalog and update local cache.

    Never deletes cached kev_entries if the external feed is unreachable.
    """
    settings = get_settings()
    sync_log = FeedSyncLog(feed_name="cisa_kev", status="running", started_at=utcnow())
    db.add(sync_log)
    db.commit()
    db.refresh(sync_log)

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=settings.http_timeout_seconds)
    try:
        response = await request_with_retry(
            http,
            "GET",
            settings.cisa_kev_url,
            max_retries=settings.http_max_retries,
        )
        payload = response.json()
        processed = upsert_kev_payload(db, payload)
        sync_log.status = "success"
        sync_log.records_processed = processed
        sync_log.completed_at = utcnow()
        db.commit()
        db.refresh(sync_log)
        logger.info("CISA KEV sync completed", extra={"extra_fields": {"records": processed}})
        return sync_log
    except Exception as exc:
        db.rollback()
        # Re-fetch log row cleanly after rollback
        log_row = db.get(FeedSyncLog, sync_log.id)
        if log_row is None:
            log_row = FeedSyncLog(feed_name="cisa_kev", started_at=sync_log.started_at)
            db.add(log_row)
        log_row.status = "failed"
        log_row.error_message = f"Offline fallback active (cached data retained): {str(exc)[:400]}"
        log_row.completed_at = utcnow()
        db.commit()
        db.refresh(log_row)
        logger.warning(
            "CISA KEV sync failed; using cached KEV records",
            extra={"extra_fields": {"error": str(exc)[:200]}},
        )
        return log_row
    finally:
        if owns_client:
            await http.aclose()
