"""Integration test: project -> ingest SBOM -> triage -> audit log -> exports & delta."""

from __future__ import annotations

import json

import httpx
import pytest

from app.models.entities import Scan
from app.services.kev_service import upsert_kev_payload
from app.services.parsers.cyclonedx import parse_cyclonedx_json
from app.services.scan_service import execute_scan_pipeline


@pytest.mark.asyncio
async def test_full_sbom_triage_audit_export_flow(test_env) -> None:
    client, SessionFactory, _root = test_env

    # 1. Setup admin
    assert (
        client.post(
            "/api/v1/setup",
            json={
                "email": "admin@vulnpulse.local",
                "full_name": "Admin User",
                "password": "StrongPassword123",
            },
        ).status_code
        == 201
    )

    # 2. Seed local KEV cache
    with SessionFactory() as db:
        upsert_kev_payload(
            db,
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2023-32681",
                        "vendorProject": "PSF",
                        "product": "Requests",
                        "vulnerabilityName": "Requests Proxy-Authorization leak",
                        "dateAdded": "2023-05-26",
                        "dueDate": "2023-06-16",
                        "shortDescription": "Leaks Proxy-Authorization header",
                        "knownRansomwareCampaignUse": "Unknown",
                    }
                ]
            },
        )
        db.commit()

    # 3. Create project via API
    proj_resp = client.post(
        "/api/v1/projects",
        json={"name": "billing-api", "description": "Billing microservice"},
    )
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    # 4. Run scan pipeline against sample CycloneDX SBOM using deterministic MockTransport
    sample_bom = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.28.1",
                    "purl": "pkg:pypi/requests@2.28.1",
                }
            ],
        }
    )

    def _mock_intel(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/v1/querybatch"):
            return httpx.Response(
                200, json={"results": [{"vulns": [{"id": "GHSA-j8r2-6x86-q33q"}]}]}
            )
        if "/v1/vulns/GHSA-j8r2-6x86-q33q" in url:
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-j8r2-6x86-q33q",
                    "aliases": ["CVE-2023-32681"],
                    "summary": "Unintended leak of Proxy-Authorization header in requests",
                    "database_specific": {"severity": "MODERATE", "cvss_score": 6.1},
                    "references": [{"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-32681"}],
                },
            )
        if "api.first.org/data/v1/epss" in url:
            return httpx.Response(200, json={"data": [{"cve": "CVE-2023-32681", "epss": "0.91"}]})
        return httpx.Response(404)

    with SessionFactory() as db:
        scan1 = Scan(
            project_id=project_id,
            source_type="upload:cyclonedx_json",
            source_ref="bom-v1.cdx.json",
            status="queued",
        )
        db.add(scan1)
        db.commit()
        db.refresh(scan1)

        async with httpx.AsyncClient(transport=httpx.MockTransport(_mock_intel)) as http:
            await execute_scan_pipeline(db, scan1, parse_cyclonedx_json(sample_bom), client=http)
        assert scan1.status == "completed"
        assert scan1.finding_count == 1
        scan1_id = scan1.id

        # Second empty scan to test delta -> resolved count == 1
        scan2 = Scan(
            project_id=project_id,
            source_type="upload:cyclonedx_json",
            source_ref="bom-v2.cdx.json",
            status="queued",
        )
        db.add(scan2)
        db.commit()
        db.refresh(scan2)
        await execute_scan_pipeline(db, scan2, [])
        scan2_id = scan2.id

    # 5. Verify prioritized finding (P1 because KEV + EPSS 0.91)
    findings_resp = client.get(f"/api/v1/findings?project_id={project_id}")
    assert findings_resp.status_code == 200
    items = findings_resp.json()["items"]
    assert len(items) == 1
    finding = items[0]
    assert finding["priority_tier"] == "P1"
    assert "CISA KEV" in finding["priority_reason"]
    assert finding["is_kev"] is True

    # 6. Update triage status
    triage_resp = client.patch(
        f"/api/v1/findings/{finding['id']}",
        json={"triage_status": "mitigated", "triage_note": "Upgraded to requests==2.32.3"},
    )
    assert triage_resp.status_code == 200
    assert triage_resp.json()["triage_status"] == "mitigated"

    # 7. Verify exports: CSV, JSON, SARIF v2.1.0
    csv_resp = client.get(f"/api/v1/exports/findings?format=csv&project_id={project_id}")
    assert csv_resp.status_code == 200
    assert "CVE-2023-32681" in csv_resp.text

    json_resp = client.get(f"/api/v1/exports/findings?format=json&project_id={project_id}")
    assert json_resp.status_code == 200
    assert json_resp.json()["total_findings"] == 1

    sarif_resp = client.get(f"/api/v1/exports/findings?format=sarif&project_id={project_id}")
    assert sarif_resp.status_code == 200
    sarif_doc = sarif_resp.json()
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == 1

    # 8. Verify scan delta
    delta_resp = client.get(f"/api/v1/scans/delta?base_scan_id={scan1_id}&target_scan_id={scan2_id}")
    assert delta_resp.status_code == 200
    assert delta_resp.json()["summary"]["resolved_count"] == 1

    # 9. Verify audit trail recorded triage and exports
    audit_resp = client.get("/api/v1/audit-logs")
    assert audit_resp.status_code == 200
    actions = {log["action"] for log in audit_resp.json()["items"]}
    assert "finding.triage" in actions
    assert "export.findings" in actions
