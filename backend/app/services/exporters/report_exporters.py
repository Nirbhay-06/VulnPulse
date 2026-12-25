"""Report exporters: CSV, JSON, and SARIF v2.1.0."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from app.db.base import utcnow
from app.models.entities import Finding

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return f"'{text}"
    return text


def serialize_finding_for_export(finding: Finding) -> dict[str, Any]:
    comp = finding.component
    vuln = finding.vulnerability
    try:
        refs = json.loads(vuln.references_json) if vuln.references_json else []
    except json.JSONDecodeError:
        refs = []
    return {
        "finding_id": finding.id,
        "project_id": finding.project_id,
        "project_name": finding.project.name if finding.project else "",
        "scan_id": finding.scan_id,
        "priority_tier": finding.priority_tier,
        "priority_reason": finding.priority_reason,
        "triage_status": finding.triage_status,
        "triage_note": finding.triage_note,
        "osv_id": vuln.osv_id,
        "cve_id": vuln.cve_id or "",
        "summary": vuln.summary,
        "severity": vuln.severity,
        "cvss_score": vuln.cvss_score,
        "epss_score": vuln.epss_score,
        "is_kev": vuln.is_kev,
        "ecosystem": comp.ecosystem,
        "component_name": comp.name,
        "component_version": comp.version,
        "purl": comp.purl or "",
        "source_file": comp.source_file,
        "references": refs,
        "created_at": finding.created_at.isoformat() if finding.created_at else "",
        "updated_at": finding.updated_at.isoformat() if finding.updated_at else "",
    }


def export_findings_csv(findings: list[Finding]) -> str:
    """Render findings as formula-injection-safe CSV."""
    output = io.StringIO()
    columns = [
        "finding_id",
        "project_name",
        "scan_id",
        "priority_tier",
        "priority_reason",
        "triage_status",
        "cve_id",
        "osv_id",
        "severity",
        "cvss_score",
        "epss_score",
        "is_kev",
        "ecosystem",
        "component_name",
        "component_version",
        "source_file",
        "triage_note",
        "summary",
    ]
    writer = csv.writer(output)
    writer.writerow(columns)
    for finding in findings:
        row = serialize_finding_for_export(finding)
        writer.writerow([_safe_csv_cell(row.get(col)) for col in columns])
    return output.getvalue()


def export_findings_json(findings: list[Finding]) -> str:
    """Render findings as a structured JSON report."""
    items = [serialize_finding_for_export(f) for f in findings]
    tier_counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for item in items:
        tier = item["priority_tier"]
        if tier in tier_counts:
            tier_counts[tier] += 1
    payload = {
        "tool": "VulnPulse",
        "version": "1.0.0",
        "generated_at": utcnow().isoformat(),
        "total_findings": len(items),
        "priority_counts": tier_counts,
        "findings": items,
    }
    return json.dumps(payload, indent=2)


def _sarif_level(tier: str) -> str:
    if tier in {"P1", "P2"}:
        return "error"
    if tier == "P3":
        return "warning"
    return "note"


def export_findings_sarif(findings: list[Finding]) -> str:
    """Render findings as SARIF v2.1.0 JSON compatible with GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        row = serialize_finding_for_export(finding)
        rule_id = row["cve_id"] or row["osv_id"]
        if rule_id not in rules_map:
            refs = row["references"]
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": (row["summary"] or rule_id)[:250]},
                "fullDescription": {"text": row["summary"] or rule_id},
                "helpUri": refs[0] if refs else f"https://osv.dev/vulnerability/{row['osv_id']}",
                "defaultConfiguration": {"level": _sarif_level(row["priority_tier"])},
                "properties": {
                    "tags": ["security", "vulnerability", "supply-chain", row["priority_tier"]],
                    "security-severity": str(row["cvss_score"] if row["cvss_score"] is not None else 0.0),
                    "is_kev": row["is_kev"],
                    "epss_score": row["epss_score"],
                },
            }

        artifact_uri = row["source_file"] or "sbom.json"
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(row["priority_tier"]),
                "message": {
                    "text": (
                        f"[{row['priority_tier']}] {row['component_name']}@{row['component_version']} "
                        f"({row['ecosystem']}): {row['priority_reason']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "finding_id": row["finding_id"],
                    "priority_tier": row["priority_tier"],
                    "priority_reason": row["priority_reason"],
                    "triage_status": row["triage_status"],
                    "osv_id": row["osv_id"],
                    "cve_id": row["cve_id"],
                    "cvss_score": row["cvss_score"],
                    "epss_score": row["epss_score"],
                    "is_kev": row["is_kev"],
                    "purl": row["purl"],
                },
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnPulse",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/Nirbhay-06/VulnPulse",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
