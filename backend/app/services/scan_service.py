"""End-to-end scan execution pipeline and scan delta computation."""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.logging import get_logger
from app.db.base import utcnow
from app.models.entities import Component, Finding, Scan, Vulnerability
from app.services.epss_service import fetch_epss_scores
from app.services.kev_service import get_cached_kev_set
from app.services.osv_client import (
    NormalizedVuln,
    OsvQueryComponent,
    dumps_references,
    query_osv_batch,
)
from app.services.parsers.models import ParsedComponent
from app.services.prioritizer import (
    get_or_create_default_policy,
    policy_to_config,
    prioritize_finding,
)

logger = get_logger("vulnpulse.services.scan")


def _upsert_vulnerability(
    db: Session,
    vuln_cache: dict[str, Vulnerability],
    norm: NormalizedVuln,
    *,
    kev_set: set[str],
    epss_map: dict[str, float],
) -> Vulnerability:
    vuln = vuln_cache.get(norm.osv_id)
    now = utcnow()
    cve_upper = norm.cve_id.upper() if norm.cve_id else None
    is_kev = bool(cve_upper and cve_upper in kev_set)
    fetched_epss = epss_map.get(cve_upper) if cve_upper else None

    if vuln is None:
        vuln = db.execute(
            select(Vulnerability).where(Vulnerability.osv_id == norm.osv_id)
        ).scalar_one_or_none()

    if vuln is None:
        vuln = Vulnerability(
            osv_id=norm.osv_id,
            cve_id=cve_upper,
            summary=norm.summary,
            severity=norm.severity,
            cvss_score=norm.cvss_score,
            epss_score=fetched_epss,
            is_kev=is_kev,
            references_json=dumps_references(norm.references),
            updated_at=now,
        )
        db.add(vuln)
        db.flush()
    else:
        vuln.cve_id = cve_upper or vuln.cve_id
        vuln.summary = norm.summary or vuln.summary
        if norm.severity != "UNKNOWN":
            vuln.severity = norm.severity
        if norm.cvss_score is not None:
            vuln.cvss_score = norm.cvss_score
        if fetched_epss is not None:
            vuln.epss_score = fetched_epss
        if is_kev:
            vuln.is_kev = True
        if norm.references:
            vuln.references_json = dumps_references(norm.references)
        vuln.updated_at = now

    vuln_cache[norm.osv_id] = vuln
    return vuln


async def execute_scan_pipeline(
    db: Session,
    scan: Scan,
    parsed_components: list[ParsedComponent],
    *,
    client: httpx.AsyncClient | None = None,
) -> Scan:
    """Persist components, query OSV.dev, enrich with KEV/EPSS, and prioritize findings."""
    scan.status = "running"
    scan.started_at = utcnow()
    db.commit()
    db.refresh(scan)

    try:
        # 1. Persist parsed components immediately so SBOM explorer works even offline
        db_components: list[Component] = []
        for pc in parsed_components:
            comp = Component(
                scan_id=scan.id,
                ecosystem=pc.ecosystem[:64],
                name=pc.name[:255],
                version=pc.version[:128],
                purl=pc.purl[:512] if pc.purl else None,
                source_file=pc.source_file[:512],
            )
            db.add(comp)
            db_components.append(comp)
        db.flush()
        scan.component_count = len(db_components)
        db.commit()

        if not db_components:
            scan.status = "completed"
            scan.finding_count = 0
            scan.completed_at = utcnow()
            db.commit()
            db.refresh(scan)
            return scan

        # 2. Batch query OSV.dev
        osv_queries = [
            OsvQueryComponent(
                ecosystem=c.ecosystem,
                name=c.name,
                version=c.version,
                purl=c.purl,
            )
            for c in db_components
        ]
        matches, warnings = await query_osv_batch(osv_queries, client=client)

        # 3. Collect unique CVE IDs and enrich using cached KEV + batched EPSS
        all_cves = {
            v.cve_id.upper()
            for vlist in matches.values()
            for v in vlist
            if v.cve_id
        }
        kev_set = get_cached_kev_set(db, all_cves)
        epss_map = await fetch_epss_scores(list(all_cves), client=client) if all_cves else {}

        # 4. Upsert vulnerabilities & create deterministic P1–P4 findings
        policy = get_or_create_default_policy(db)
        policy_cfg = policy_to_config(policy)
        vuln_cache: dict[str, Vulnerability] = {}
        finding_keys_seen: set[tuple[int, int]] = set()
        findings_created = 0
        now = utcnow()

        for comp_idx, norm_vulns in matches.items():
            comp = db_components[comp_idx]
            for norm in norm_vulns:
                vuln = _upsert_vulnerability(
                    db,
                    vuln_cache,
                    norm,
                    kev_set=kev_set,
                    epss_map=epss_map,
                )
                key = (comp.id, vuln.id)
                if key in finding_keys_seen:
                    continue
                finding_keys_seen.add(key)

                prio = prioritize_finding(
                    is_kev=vuln.is_kev,
                    epss_score=vuln.epss_score,
                    cvss_score=vuln.cvss_score,
                    severity=vuln.severity,
                    policy=policy_cfg,
                )
                db.add(
                    Finding(
                        project_id=scan.project_id,
                        scan_id=scan.id,
                        component_id=comp.id,
                        vulnerability_id=vuln.id,
                        priority_tier=prio.tier,
                        priority_reason=prio.reason,
                        triage_status="open",
                        triage_note="",
                        created_at=now,
                        updated_at=now,
                    )
                )
                findings_created += 1

        scan.finding_count = findings_created
        scan.status = "completed_with_warnings" if warnings else "completed"
        scan.error_message = "; ".join(warnings)[:1500] if warnings else None
        scan.completed_at = utcnow()
        db.commit()
        db.refresh(scan)
        logger.info(
            "Scan pipeline finished",
            extra={
                "extra_fields": {
                    "scan_id": scan.id,
                    "components": scan.component_count,
                    "findings": scan.finding_count,
                    "status": scan.status,
                }
            },
        )
        return scan
    except Exception as exc:
        db.rollback()
        failed_scan = db.get(Scan, scan.id)
        if failed_scan is not None:
            failed_scan.status = "failed"
            failed_scan.error_message = str(exc)[:1000]
            failed_scan.completed_at = utcnow()
            db.commit()
            db.refresh(failed_scan)
            return failed_scan
        raise


def compute_scan_delta(db: Session, base_scan_id: int, target_scan_id: int) -> dict[str, Any]:
    """Compare findings between two scans within the same project."""
    base_findings = (
        db.execute(
            select(Finding)
            .where(Finding.scan_id == base_scan_id)
            .options(joinedload(Finding.component), joinedload(Finding.vulnerability))
        )
        .scalars()
        .all()
    )
    target_findings = (
        db.execute(
            select(Finding)
            .where(Finding.scan_id == target_scan_id)
            .options(joinedload(Finding.component), joinedload(Finding.vulnerability))
        )
        .scalars()
        .all()
    )

    def _key(f: Finding) -> tuple[str, str, str]:
        return (
            f.component.ecosystem.lower(),
            f.component.name.lower(),
            (f.vulnerability.cve_id or f.vulnerability.osv_id).upper(),
        )

    def _serialize(f: Finding) -> dict[str, Any]:
        return {
            "finding_id": f.id,
            "ecosystem": f.component.ecosystem,
            "component_name": f.component.name,
            "component_version": f.component.version,
            "vulnerability_id": f.vulnerability.cve_id or f.vulnerability.osv_id,
            "osv_id": f.vulnerability.osv_id,
            "priority_tier": f.priority_tier,
            "priority_reason": f.priority_reason,
            "triage_status": f.triage_status,
            "cvss_score": f.vulnerability.cvss_score,
            "epss_score": f.vulnerability.epss_score,
            "is_kev": f.vulnerability.is_kev,
        }

    base_map = {_key(f): f for f in base_findings}
    target_map = {_key(f): f for f in target_findings}

    new_keys = sorted(set(target_map) - set(base_map))
    persisting_keys = sorted(set(target_map) & set(base_map))
    resolved_keys = sorted(set(base_map) - set(target_map))

    return {
        "base_scan_id": base_scan_id,
        "target_scan_id": target_scan_id,
        "summary": {
            "new_count": len(new_keys),
            "persisting_count": len(persisting_keys),
            "resolved_count": len(resolved_keys),
        },
        "new": [_serialize(target_map[k]) for k in new_keys],
        "persisting": [_serialize(target_map[k]) for k in persisting_keys],
        "resolved": [_serialize(base_map[k]) for k in resolved_keys],
    }
