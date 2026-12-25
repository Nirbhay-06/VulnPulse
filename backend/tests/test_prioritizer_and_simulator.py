"""Unit tests for deterministic P1–P4 prioritizer and non-mutating policy simulator."""

from __future__ import annotations

from app.models.entities import Component, Finding, Project, Scan, Vulnerability
from app.services.policy_simulator import simulate_policy_impact
from app.services.prioritizer import PolicyConfig, prioritize_finding


def test_prioritizer_p1_through_p4_and_reasons() -> None:
    policy = PolicyConfig(
        p1_epss_threshold=0.70,
        p2_epss_threshold=0.30,
        p1_cvss_threshold=9.0,
        p2_cvss_threshold=7.0,
        kev_auto_p1=True,
    )

    p1_kev = prioritize_finding(
        is_kev=True, epss_score=0.91, cvss_score=7.5, severity="HIGH", policy=policy
    )
    assert p1_kev.tier == "P1"
    assert "CISA KEV" in p1_kev.reason
    assert "0.91" in p1_kev.reason

    p1_epss = prioritize_finding(
        is_kev=False, epss_score=0.82, cvss_score=6.0, severity="MEDIUM", policy=policy
    )
    assert p1_epss.tier == "P1"
    assert "EPSS" in p1_epss.reason

    p2_cvss = prioritize_finding(
        is_kev=False, epss_score=0.12, cvss_score=7.8, severity="HIGH", policy=policy
    )
    assert p2_cvss.tier == "P2"
    assert "CVSS" in p2_cvss.reason

    p3_med = prioritize_finding(
        is_kev=False, epss_score=0.05, cvss_score=5.3, severity="MEDIUM", policy=policy
    )
    assert p3_med.tier == "P3"

    p4_low = prioritize_finding(
        is_kev=False, epss_score=0.01, cvss_score=2.1, severity="LOW", policy=policy
    )
    assert p4_low.tier == "P4"


def test_policy_simulator_is_non_mutating(test_env) -> None:
    _client, SessionFactory, _root = test_env
    with SessionFactory() as db:
        project = Project(name="sim-proj", description="")
        db.add(project)
        db.flush()
        scan = Scan(project_id=project.id, source_type="upload", source_ref="bom.json", status="completed")
        db.add(scan)
        db.flush()
        comp = Component(scan_id=scan.id, ecosystem="PyPI", name="demo", version="1.0.0")
        db.add(comp)
        db.flush()
        vuln = Vulnerability(
            osv_id="GHSA-test-1111",
            cve_id="CVE-2024-9999",
            summary="Test vuln",
            severity="HIGH",
            cvss_score=7.5,
            epss_score=0.55,
            is_kev=False,
        )
        db.add(vuln)
        db.flush()
        finding = Finding(
            project_id=project.id,
            scan_id=scan.id,
            component_id=comp.id,
            vulnerability_id=vuln.id,
            priority_tier="P2",
            priority_reason="P2: Elevated exploit probability",
        )
        db.add(finding)
        db.commit()

        # Lower P1 EPSS threshold to 0.50 -> finding would promote P2 -> P1
        sim = simulate_policy_impact(
            db,
            PolicyConfig(
                p1_epss_threshold=0.50,
                p2_epss_threshold=0.20,
                p1_cvss_threshold=9.0,
                p2_cvss_threshold=7.0,
                kev_auto_p1=True,
            ),
        )
        assert sim["changed_count"] == 1
        assert sim["before_counts"]["P2"] == 1
        assert sim["after_counts"]["P1"] == 1

        # Verify database row was NOT mutated
        db.refresh(finding)
        assert finding.priority_tier == "P2"
