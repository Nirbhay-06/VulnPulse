"""FIRST EPSS (Exploit Prediction Scoring System) batched lookup & sync service."""

from __future__ import annotations

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models.entities import FeedSyncLog, Vulnerability
from app.services.http_utils import request_with_retry

logger = get_logger("vulnpulse.services.epss")

EPSS_BATCH_SIZE = 100


async def fetch_epss_scores(
    cve_ids: list[str],
    *,
    client: httpx.AsyncClient | None = None,
) -> dict[str, float]:
    """Fetch EPSS probability scores (0.0–1.0) in batches for the given CVE IDs.

    Gracefully returns partial or empty mapping if FIRST EPSS API is unreachable.
    """
    unique_cves = sorted({c.strip().upper() for c in cve_ids if c and c.upper().startswith("CVE-")})
    if not unique_cves:
        return {}

    settings = get_settings()
    scores: dict[str, float] = {}
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=settings.http_timeout_seconds)
    try:
        for i in range(0, len(unique_cves), EPSS_BATCH_SIZE):
            batch = unique_cves[i : i + EPSS_BATCH_SIZE]
            response = await request_with_retry(
                http,
                "GET",
                settings.first_epss_url,
                params={"cve": ",".join(batch)},
                max_retries=settings.http_max_retries,
            )
            payload = response.json()
            for item in payload.get("data", []):
                cve = str(item.get("cve", "")).strip().upper()
                raw_score = item.get("epss")
                if not cve or raw_score is None:
                    continue
                try:
                    scores[cve] = max(0.0, min(1.0, float(raw_score)))
                except (TypeError, ValueError):
                    continue
    except Exception as exc:
        logger.warning(
            "FIRST EPSS lookup failed; retaining cached scores",
            extra={"extra_fields": {"error": str(exc)[:200], "fetched_before_error": len(scores)}},
        )
    finally:
        if owns_client:
            await http.aclose()

    return scores


async def sync_epss_for_known_cves(
    db: Session,
    *,
    client: httpx.AsyncClient | None = None,
) -> FeedSyncLog:
    """Refresh cached EPSS scores for all CVE-linked vulnerabilities in the DB."""
    settings = get_settings()
    sync_log = FeedSyncLog(feed_name="first_epss", status="running", started_at=utcnow())
    db.add(sync_log)
    db.commit()
    db.refresh(sync_log)

    vulns = (
        db.execute(select(Vulnerability).where(Vulnerability.cve_id.is_not(None))).scalars().all()
    )
    cve_ids = sorted({v.cve_id.upper() for v in vulns if v.cve_id and v.cve_id.upper().startswith("CVE-")})

    if not cve_ids:
        sync_log.status = "success"
        sync_log.records_processed = 0
        sync_log.completed_at = utcnow()
        db.commit()
        db.refresh(sync_log)
        return sync_log

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=settings.http_timeout_seconds)
    try:
        scores: dict[str, float] = {}
        for i in range(0, len(cve_ids), EPSS_BATCH_SIZE):
            batch = cve_ids[i : i + EPSS_BATCH_SIZE]
            response = await request_with_retry(
                http,
                "GET",
                settings.first_epss_url,
                params={"cve": ",".join(batch)},
                max_retries=settings.http_max_retries,
            )
            payload = response.json()
            for item in payload.get("data", []):
                cve = str(item.get("cve", "")).strip().upper()
                if not cve or item.get("epss") is None:
                    continue
                try:
                    scores[cve] = max(0.0, min(1.0, float(item["epss"])))
                except (TypeError, ValueError):
                    continue

        now = utcnow()
        updated = 0
        for vuln in vulns:
            if vuln.cve_id and vuln.cve_id.upper() in scores:
                vuln.epss_score = scores[vuln.cve_id.upper()]
                vuln.updated_at = now
                updated += 1

        sync_log.status = "success"
        sync_log.records_processed = updated
        sync_log.completed_at = utcnow()
        db.commit()
        db.refresh(sync_log)
        logger.info("FIRST EPSS sync completed", extra={"extra_fields": {"records": updated}})
        return sync_log
    except Exception as exc:
        db.rollback()
        log_row = db.get(FeedSyncLog, sync_log.id)
        if log_row is None:
            log_row = FeedSyncLog(feed_name="first_epss", started_at=sync_log.started_at)
            db.add(log_row)
        log_row.status = "failed"
        log_row.error_message = f"Offline fallback active (cached scores retained): {str(exc)[:400]}"
        log_row.completed_at = utcnow()
        db.commit()
        db.refresh(log_row)
        logger.warning(
            "FIRST EPSS sync failed; retaining cached scores",
            extra={"extra_fields": {"error": str(exc)[:200]}},
        )
        return log_row
    finally:
        if owns_client:
            await http.aclose()
