"""Scan ingestion (file upload, local path, Docker image), status polling, and delta API."""

from __future__ import annotations

import asyncio
import math
from pathlib import Path
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    Query,
    Request,
    UploadFile,
    status,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.core.config import get_settings
from app.core.deps import require_analyst_or_admin
from app.core.errors import AppError, NotFoundError, PayloadTooLargeError
from app.core.rate_limit import limiter
from app.core.security import resolve_safe_scan_path
from app.db.session import SessionLocal, get_db
from app.models.entities import Project, Scan, User
from app.schemas.common import PaginatedResponse
from app.schemas.domain import DockerScanRequest, LocalPathScanRequest, ScanOut
from app.services.audit_service import record_audit_log
from app.services.parsers.dispatcher import parse_file_bytes, parse_local_path
from app.services.parsers.models import ParsedComponent, ParserError
from app.services.scan_service import compute_scan_delta, execute_scan_pipeline
from app.services.scanners.cli_scanners import (
    detect_cli_scanners,
    run_syft_docker_scan,
    run_trivy_sbom_scan,
    validate_docker_image_ref,
)

router = APIRouter(prefix="/scans", tags=["scans"])
settings = get_settings()


def _scan_to_out(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id,
        project_id=scan.project_id,
        project_name=scan.project.name if scan.project else None,
        source_type=scan.source_type,
        source_ref=scan.source_ref,
        status=scan.status,
        error_message=scan.error_message,
        component_count=scan.component_count,
        finding_count=scan.finding_count,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_at=scan.created_at,
        created_by=scan.created_by,
    )


def _run_scan_bg(scan_id: int, components: list[ParsedComponent]) -> None:
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        asyncio.run(execute_scan_pipeline(db, scan, components))
    finally:
        db.close()


def _run_docker_scan_bg(scan_id: int, image_ref: str, scanner: str) -> None:
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        try:
            comps = (
                run_syft_docker_scan(image_ref)
                if scanner == "syft"
                else run_trivy_sbom_scan(image_ref)
            )
        except Exception as exc:
            from app.db.base import utcnow

            scan.status = "failed"
            scan.error_message = str(exc)[:1000]
            scan.completed_at = utcnow()
            db.commit()
            return
        asyncio.run(execute_scan_pipeline(db, scan, comps))
    finally:
        db.close()


@router.get("", response_model=PaginatedResponse[ScanOut])
def list_scans(
    project_id: int | None = Query(default=None),
    scan_status: str | None = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> PaginatedResponse[ScanOut]:
    stmt = select(Scan).options(joinedload(Scan.project))
    count_stmt = select(func.count(Scan.id))
    if project_id is not None:
        stmt = stmt.where(Scan.project_id == project_id)
        count_stmt = count_stmt.where(Scan.project_id == project_id)
    if scan_status:
        stmt = stmt.where(Scan.status == scan_status)
        count_stmt = count_stmt.where(Scan.status == scan_status)

    total = int(db.execute(count_stmt).scalar_one())
    rows = (
        db.execute(
            stmt.order_by(Scan.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        )
        .scalars()
        .all()
    )
    pages = math.ceil(total / page_size) if total else 0
    return PaginatedResponse(
        items=[_scan_to_out(s) for s in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/delta")
def scan_delta(
    base_scan_id: int = Query(...),
    target_scan_id: int = Query(...),
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> dict[str, Any]:
    base = db.get(Scan, base_scan_id)
    target = db.get(Scan, target_scan_id)
    if base is None or target is None:
        raise NotFoundError("One or both scans were not found.")
    if base.project_id != target.project_id:
        raise AppError("Scans must belong to the same project to compute a delta.")
    return compute_scan_delta(db, base_scan_id, target_scan_id)


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_analyst_or_admin),
) -> ScanOut:
    scan = db.execute(
        select(Scan).where(Scan.id == scan_id).options(joinedload(Scan.project))
    ).scalar_one_or_none()
    if scan is None:
        raise NotFoundError("Scan not found.")
    return _scan_to_out(scan)


@router.post("/upload", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(settings.rate_limit_scan)
async def upload_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    project_id: int = Form(...),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> ScanOut:
    project = db.get(Project, project_id)
    if project is None:
        raise NotFoundError("Project not found.")

    # Stream-read with strict 15 MB cap to avoid memory exhaustion
    max_bytes = get_settings().max_upload_bytes
    chunks: list[bytes] = []
    total_read = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            raise PayloadTooLargeError(
                f"Uploaded file exceeds the {get_settings().max_upload_mb} MB limit."
            )
        chunks.append(chunk)
    content = b"".join(chunks)
    safe_filename = Path(file.filename or "upload.json").name

    try:
        fmt, components = parse_file_bytes(safe_filename, content)
    except ParserError as exc:
        raise AppError(str(exc), status_code=status.HTTP_400_BAD_REQUEST, error_code="parse_error") from exc

    scan = Scan(
        project_id=project.id,
        source_type=f"upload:{fmt}",
        source_ref=safe_filename[:512],
        status="queued",
        component_count=len(components),
        created_by=user.id,
    )
    db.add(scan)
    db.flush()
    record_audit_log(
        db,
        user_id=user.id,
        action="scan.upload",
        resource_type="scan",
        resource_id=scan.id,
        details={
            "project_id": project.id,
            "filename": safe_filename,
            "format": fmt,
            "components": len(components),
        },
    )
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(_run_scan_bg, scan.id, components)
    scan.project = project
    return _scan_to_out(scan)


@router.post("/local-path", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(settings.rate_limit_scan)
def local_path_scan(
    request: Request,
    payload: LocalPathScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> ScanOut:
    project = db.get(Project, payload.project_id)
    if project is None:
        raise NotFoundError("Project not found.")

    try:
        resolved = resolve_safe_scan_path(payload.path)
    except ValueError as exc:
        raise AppError(str(exc), status_code=status.HTTP_400_BAD_REQUEST, error_code="invalid_path") from exc

    try:
        fmt, components = parse_local_path(resolved)
    except ParserError as exc:
        raise AppError(str(exc), status_code=status.HTTP_400_BAD_REQUEST, error_code="parse_error") from exc

    root = get_settings().resolved_scan_root
    display_ref = str(resolved.relative_to(root)) if resolved.is_relative_to(root) else resolved.name

    scan = Scan(
        project_id=project.id,
        source_type=f"local:{fmt}",
        source_ref=display_ref[:512] or ".",
        status="queued",
        component_count=len(components),
        created_by=user.id,
    )
    db.add(scan)
    db.flush()
    record_audit_log(
        db,
        user_id=user.id,
        action="scan.local_path",
        resource_type="scan",
        resource_id=scan.id,
        details={
            "project_id": project.id,
            "path": display_ref,
            "format": fmt,
            "components": len(components),
        },
    )
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(_run_scan_bg, scan.id, components)
    scan.project = project
    return _scan_to_out(scan)


@router.post("/docker", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(settings.rate_limit_scan)
def docker_scan(
    request: Request,
    payload: DockerScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(require_analyst_or_admin),
) -> ScanOut:
    project = db.get(Project, payload.project_id)
    if project is None:
        raise NotFoundError("Project not found.")

    try:
        safe_ref = validate_docker_image_ref(payload.image_ref)
    except ValueError as exc:
        raise AppError(str(exc), status_code=status.HTTP_400_BAD_REQUEST, error_code="invalid_image") from exc

    scanners = detect_cli_scanners()
    chosen = scanners.get(payload.scanner)
    if not chosen or not chosen.available:
        raise AppError(
            f"Scanner '{payload.scanner}' is not installed on this server. "
            "Install it or upload a CycloneDX/SPDX SBOM JSON file instead.",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            error_code="scanner_unavailable",
        )

    scan = Scan(
        project_id=project.id,
        source_type=f"docker:{payload.scanner}",
        source_ref=safe_ref,
        status="queued",
        created_by=user.id,
    )
    db.add(scan)
    db.flush()
    record_audit_log(
        db,
        user_id=user.id,
        action="scan.docker",
        resource_type="scan",
        resource_id=scan.id,
        details={"project_id": project.id, "image_ref": safe_ref, "scanner": payload.scanner},
    )
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(_run_docker_scan_bg, scan.id, safe_ref, payload.scanner)
    scan.project = project
    return _scan_to_out(scan)
