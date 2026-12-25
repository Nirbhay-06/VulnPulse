"""Tests for first-run setup, setup lock, auth sessions, and server-side RBAC."""

from __future__ import annotations


def test_first_run_setup_and_permanent_lock(test_env) -> None:
    client, _sf, _root = test_env

    # Empty DB -> needs setup
    status = client.get("/api/v1/auth/status").json()
    assert status["needs_setup"] is True
    assert status["authenticated"] is False

    # Protected route blocked before auth
    assert client.get("/api/v1/projects").status_code == 401

    # Complete one-time admin setup
    resp = client.post(
        "/api/v1/setup",
        json={
            "email": "admin@vulnpulse.local",
            "full_name": "Root Admin",
            "password": "StrongPassword123",
        },
    )
    assert resp.status_code == 201
    assert resp.json()["user"]["role"] == "admin"

    # Second setup attempt MUST be permanently locked with 403
    locked = client.post(
        "/api/v1/setup",
        json={
            "email": "attacker@vulnpulse.local",
            "full_name": "Attacker",
            "password": "AnotherPassword123",
        },
    )
    assert locked.status_code == 403

    # Auth status reflects setup complete and authenticated session
    after = client.get("/api/v1/auth/status").json()
    assert after["needs_setup"] is False
    assert after["authenticated"] is True

    # Logout clears session
    assert client.post("/api/v1/auth/logout").status_code == 200
    assert client.get("/api/v1/projects").status_code == 401


def test_login_and_rbac_enforcement(test_env) -> None:
    client, _sf, _root = test_env

    # Setup admin
    client.post(
        "/api/v1/setup",
        json={
            "email": "admin@vulnpulse.local",
            "full_name": "Admin User",
            "password": "StrongPassword123",
        },
    )

    # Admin creates analyst user
    create_resp = client.post(
        "/api/v1/users",
        json={
            "email": "analyst@vulnpulse.local",
            "full_name": "Analyst User",
            "password": "AnalystPassword123",
            "role": "analyst",
        },
    )
    assert create_resp.status_code == 201

    # Admin can access audit logs
    assert client.get("/api/v1/audit-logs").status_code == 200

    # Wrong password rejected
    client.post("/api/v1/auth/logout")
    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@vulnpulse.local", "password": "WrongPassword1"},
    )
    assert bad.status_code == 401

    # Analyst login succeeds
    ok = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@vulnpulse.local", "password": "AnalystPassword123"},
    )
    assert ok.status_code == 200
    token = ok.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Analyst can read projects & simulate policies
    assert client.get("/api/v1/projects", headers=headers).status_code == 200
    assert (
        client.post(
            "/api/v1/policies/simulate",
            headers=headers,
            json={
                "p1_epss_threshold": 0.6,
                "p2_epss_threshold": 0.2,
                "p1_cvss_threshold": 9.0,
                "p2_cvss_threshold": 7.0,
                "kev_auto_p1": True,
            },
        ).status_code
        == 200
    )

    # Analyst BLOCKED from admin-only endpoints
    assert client.get("/api/v1/users", headers=headers).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=headers).status_code == 403
    assert client.post("/api/v1/feeds/sync/kev", headers=headers).status_code == 403
    assert (
        client.post(
            "/api/v1/policies",
            headers=headers,
            json={
                "name": "Unauthorized Policy",
                "p1_epss_threshold": 0.8,
                "p2_epss_threshold": 0.4,
                "p1_cvss_threshold": 9.0,
                "p2_cvss_threshold": 7.0,
                "kev_auto_p1": True,
            },
        ).status_code
        == 403
    )
