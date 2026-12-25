"""System health, CLI scanner availability, and runtime configuration summary."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.deps import require_analyst_or_admin
from app.db.session import get_db
from app.models.entities import KevEntry, User
from app.services.scanners.cli_scanners import detect_cli_scanners

router = APIRouter(prefix="/system", tags=["system"])


@router.get("/status")
def system_status(
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    settings = get_settings()
    kev_count = int(db.execute(select(func.count(KevEntry.cve_id))).scalar_one())
    scanners = [s.to_dict() for s in detect_cli_scanners().values()]
    return {
        "app_name": settings.app_name,
        "version": "1.0.0",
        "environment": settings.app_env,
        "database_engine": "sqlite_wal" if settings.is_sqlite else "postgresql",
        "max_upload_mb": settings.max_upload_mb,
        "scan_allowed_root": settings.resolved_scan_root.name,
        "kev_cache_count": kev_count,
        "pure_python_parsers": [
            "cyclonedx_json",
            "spdx_json",
            "package_lock_json",
            "requirements_txt",
            "go_mod",
        ],
        "cli_scanners": scanners,
    }
