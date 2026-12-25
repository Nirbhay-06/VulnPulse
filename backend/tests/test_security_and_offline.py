"""Security guardrail and offline resilience tests."""

from __future__ import annotations

import httpx
import pytest

from app.core.security import resolve_safe_scan_path
from app.services.kev_service import sync_cisa_kev, upsert_kev_payload


def test_path_traversal_blocked(test_env) -> None:
    client, _sf, scan_root = test_env

    # Create valid file inside root
    good_file = scan_root / "requirements.txt"
    good_file.write_text("requests==2.31.0\n", encoding="utf-8")
    assert resolve_safe_scan_path("requirements.txt", scan_root) == good_file.resolve()

    # Traversal attempt rejected
    with pytest.raises(ValueError, match="Path traversal blocked"):
        resolve_safe_scan_path("../../etc/passwd", scan_root)

    # Also test via REST API
    client.post(
        "/api/v1/setup",
        json={
            "email": "admin@vulnpulse.local",
            "full_name": "Admin",
            "password": "StrongPassword123",
        },
    )
    proj_id = client.post("/api/v1/projects", json={"name": "sec-test"}).json()["id"]
    resp = client.post(
        "/api/v1/scans/local-path",
        json={"project_id": proj_id, "path": "../../etc/passwd"},
    )
    assert resp.status_code == 400
    assert "traversal" in resp.json()["detail"].lower()


def test_oversized_upload_rejected(test_env) -> None:
    client, _sf, _root = test_env
    client.post(
        "/api/v1/setup",
        json={
            "email": "admin@vulnpulse.local",
            "full_name": "Admin",
            "password": "StrongPassword123",
        },
    )
    proj_id = client.post("/api/v1/projects", json={"name": "upload-test"}).json()["id"]

    # 16 MB payload exceeds default 15 MB cap
    oversized = b"a" * (16 * 1024 * 1024)
    resp = client.post(
        "/api/v1/scans/upload",
        data={"project_id": str(proj_id)},
        files={"file": ("requirements.txt", oversized, "text/plain")},
    )
    assert resp.status_code == 413


@pytest.mark.asyncio
async def test_offline_kev_sync_retains_cached_entries(test_env) -> None:
    _client, SessionFactory, _root = test_env
    with SessionFactory() as db:
        # Seed cached KEV entry
        upsert_kev_payload(
            db,
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-44228",
                        "vendorProject": "Apache",
                        "product": "Log4j",
                        "vulnerabilityName": "Log4Shell",
                        "dateAdded": "2021-12-10",
                        "dueDate": "2021-12-24",
                        "shortDescription": "RCE in Log4j",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ]
            },
        )
        db.commit()

        # Simulate offline failure with httpx MockTransport
        def _offline_handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Network unreachable")

        async with httpx.AsyncClient(transport=httpx.MockTransport(_offline_handler)) as http:
            log = await sync_cisa_kev(db, client=http)

        assert log.status == "failed"
        assert "Offline fallback" in (log.error_message or "")

        # Cached KEV entry MUST remain intact
        from app.models.entities import KevEntry

        cached = db.get(KevEntry, "CVE-2021-44228")
        assert cached is not None
        assert cached.product == "Log4j"
