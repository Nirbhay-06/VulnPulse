"""Async OSV.dev API client with batched matching and advisory normalization."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.logging import get_logger
from app.services.http_utils import request_with_retry

logger = get_logger("vulnpulse.services.osv")

OSV_BATCH_SIZE = 100
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


@dataclass(frozen=True)
class NormalizedVuln:
    osv_id: str
    cve_id: str | None
    summary: str
    severity: str
    cvss_score: float | None
    references: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class OsvQueryComponent:
    ecosystem: str
    name: str
    version: str
    purl: str | None = None


def _parse_cvss_score_from_vector(score_str: str) -> float | None:
    """Attempt numeric parse; if vector string is present without score, return None."""
    try:
        val = float(score_str)
        if 0.0 <= val <= 10.0:
            return round(val, 1)
    except (TypeError, ValueError):
        return None
    return None


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _extract_cve_id(raw: dict[str, Any]) -> str | None:
    osv_id = str(raw.get("id", ""))
    if _CVE_RE.fullmatch(osv_id):
        return osv_id.upper()
    for alias in raw.get("aliases") or []:
        if isinstance(alias, str) and _CVE_RE.fullmatch(alias.strip()):
            return alias.strip().upper()
    match = _CVE_RE.search(osv_id)
    return match.group(0).upper() if match else None


def normalize_osv_advisory(raw: dict[str, Any]) -> NormalizedVuln:
    """Convert raw OSV vulnerability JSON into a NormalizedVuln record."""
    osv_id = str(raw.get("id", "")).strip()
    cve_id = _extract_cve_id(raw)
    summary = str(raw.get("summary") or raw.get("details") or osv_id).strip()[:1000]

    cvss_score: float | None = None
    db_specific = raw.get("database_specific") or {}
    if isinstance(db_specific, dict):
        raw_cvss = db_specific.get("cvss_score") or db_specific.get("score")
        if raw_cvss is not None:
            cvss_score = _parse_cvss_score_from_vector(str(raw_cvss))

    severity_raw = str(db_specific.get("severity", "")).upper() if isinstance(db_specific, dict) else ""
    if severity_raw == "MODERATE":
        severity_raw = "MEDIUM"

    if cvss_score is None:
        for sev in raw.get("severity") or []:
            if not isinstance(sev, dict):
                continue
            parsed = _parse_cvss_score_from_vector(str(sev.get("score", "")))
            if parsed is not None:
                cvss_score = parsed
                break

    if severity_raw not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        severity_raw = _severity_from_cvss(cvss_score)

    # Approximate representative score when OSV only supplies categorical severity
    if cvss_score is None and severity_raw in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        cvss_score = {"CRITICAL": 9.5, "HIGH": 7.8, "MEDIUM": 5.3, "LOW": 2.5}[severity_raw]

    references: list[str] = []
    for ref in raw.get("references") or []:
        if isinstance(ref, dict) and ref.get("url"):
            references.append(str(ref["url"]))
        if len(references) >= 12:
            break

    return NormalizedVuln(
        osv_id=osv_id,
        cve_id=cve_id,
        summary=summary,
        severity=severity_raw,
        cvss_score=cvss_score,
        references=references,
    )


def _build_osv_query_payload(comp: OsvQueryComponent) -> dict[str, Any]:
    if comp.purl:
        return {"package": {"purl": comp.purl}}
    payload: dict[str, Any] = {"package": {"name": comp.name}}
    if comp.ecosystem:
        payload["package"]["ecosystem"] = comp.ecosystem
    if comp.version:
        payload["version"] = comp.version
    return payload


async def query_osv_single(
    comp: OsvQueryComponent,
    *,
    client: httpx.AsyncClient | None = None,
) -> list[NormalizedVuln]:
    """Query OSV /v1/query for a single component."""
    settings = get_settings()
    base = settings.osv_api_base_url.rstrip("/")
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=settings.http_timeout_seconds)
    try:
        response = await request_with_retry(
            http,
            "POST",
            f"{base}/query",
            json=_build_osv_query_payload(comp),
            max_retries=settings.http_max_retries,
        )
        vulns = response.json().get("vulns") or []
        return [normalize_osv_advisory(v) for v in vulns if isinstance(v, dict) and v.get("id")]
    finally:
        if owns_client:
            await http.aclose()


async def query_osv_batch(
    components: list[OsvQueryComponent],
    *,
    client: httpx.AsyncClient | None = None,
) -> tuple[dict[int, list[NormalizedVuln]], list[str]]:
    """Query OSV /v1/querybatch for components, returning (index -> vulns, warnings).

    Fetches full advisory records for matched vulnerability IDs concurrently with
    bounded concurrency so scans remain fast and resilient.
    """
    if not components:
        return {}, []

    settings = get_settings()
    base = settings.osv_api_base_url.rstrip("/")
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=settings.http_timeout_seconds)

    matches_by_index: dict[int, list[str]] = {}
    unique_vuln_ids: set[str] = set()
    warnings: list[str] = []

    try:
        for offset in range(0, len(components), OSV_BATCH_SIZE):
            batch = components[offset : offset + OSV_BATCH_SIZE]
            queries = [_build_osv_query_payload(c) for c in batch]
            try:
                response = await request_with_retry(
                    http,
                    "POST",
                    f"{base}/querybatch",
                    json={"queries": queries},
                    max_retries=settings.http_max_retries,
                )
                results = response.json().get("results") or []
                for local_idx, result in enumerate(results):
                    vuln_ids = [
                        str(v["id"]).strip()
                        for v in (result.get("vulns") or [])
                        if isinstance(v, dict) and v.get("id")
                    ]
                    if vuln_ids:
                        matches_by_index[offset + local_idx] = vuln_ids
                        unique_vuln_ids.update(vuln_ids)
            except Exception as exc:
                warnings.append(
                    f"OSV batch {offset}–{offset + len(batch)} failed (offline/network): {str(exc)[:200]}"
                )
                logger.warning(
                    "OSV querybatch chunk failed",
                    extra={"extra_fields": {"offset": offset, "error": str(exc)[:200]}},
                )

        # Fetch full details for matched IDs with bounded concurrency
        advisory_cache: dict[str, NormalizedVuln] = {}
        sem = asyncio.Semaphore(10)

        async def _fetch_one(vuln_id: str) -> None:
            async with sem:
                try:
                    resp = await request_with_retry(
                        http,
                        "GET",
                        f"{base}/vulns/{vuln_id}",
                        max_retries=2,
                    )
                    advisory_cache[vuln_id] = normalize_osv_advisory(resp.json())
                except Exception:
                    # Graceful minimal record if individual detail fetch fails
                    advisory_cache[vuln_id] = normalize_osv_advisory({"id": vuln_id})

        if unique_vuln_ids:
            await asyncio.gather(*(_fetch_one(vid) for vid in sorted(unique_vuln_ids)))

        resolved: dict[int, list[NormalizedVuln]] = {}
        for idx, vids in matches_by_index.items():
            resolved[idx] = [advisory_cache[vid] for vid in vids if vid in advisory_cache]
        return resolved, warnings
    finally:
        if owns_client:
            await http.aclose()


def dumps_references(references: list[str]) -> str:
    """Serialize advisory reference URLs safely to JSON."""
    return json.dumps(references[:12])
