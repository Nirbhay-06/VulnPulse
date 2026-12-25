"""Shared pytest fixtures providing an isolated SQLite database and scan root."""

from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

# Configure environment before importing app modules
os.environ["APP_ENV"] = "testing"
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only-at-least-32-chars"

from app.core.config import get_settings
from app.core.rate_limit import limiter
from app.db.base import Base
from app.db.session import create_db_engine, get_db


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[tuple[TestClient, sessionmaker[Session], Path], None, None]:
    db_file = tmp_path / "test_vulnpulse.db"
    scan_root = tmp_path / "scan_root"
    scan_root.mkdir(parents=True, exist_ok=True)
    db_url = f"sqlite:///{db_file}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SCAN_ALLOWED_ROOT", str(scan_root))
    get_settings.cache_clear()

    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    # Patch SessionLocal references used by background tasks and health check
    import app.api.v1.feeds as feeds_mod
    import app.api.v1.scans as scans_mod
    import app.db.session as session_mod
    import app.main as main_mod

    monkeypatch.setattr(session_mod, "SessionLocal", TestingSession)
    monkeypatch.setattr(main_mod, "SessionLocal", TestingSession)
    monkeypatch.setattr(scans_mod, "SessionLocal", TestingSession)
    monkeypatch.setattr(feeds_mod, "SessionLocal", TestingSession)

    # Disable rate limits inside functional tests unless explicitly testing them
    limiter.enabled = False

    def _override_get_db() -> Generator[Session, None, None]:
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    main_mod.app.dependency_overrides[get_db] = _override_get_db

    with TestClient(main_mod.app) as client:
        yield client, TestingSession, scan_root

    main_mod.app.dependency_overrides.clear()
    limiter.enabled = True
    engine.dispose()
    get_settings.cache_clear()
