"""VulnPulse FastAPI application entrypoint."""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi.middleware import SlowAPIMiddleware
from sqlalchemy import text

from app.api.v1.router import api_v1_router
from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger, request_id_ctx
from app.core.rate_limit import limiter
from app.db.session import SessionLocal
from app.services.scanners.cli_scanners import detect_cli_scanners

settings = get_settings()
configure_logging(settings.log_level)
logger = get_logger("vulnpulse.main")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    settings.ensure_runtime_dirs()
    detect_cli_scanners(refresh=True)
    logger.info(
        "VulnPulse API started",
        extra={"extra_fields": {"env": settings.app_env, "sqlite": settings.is_sqlite}},
    )
    yield
    logger.info("VulnPulse API shutting down")


app = FastAPI(
    title="VulnPulse API",
    description="Risk-based SBOM and supply-chain vulnerability prioritizer",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# Rate limiting
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def request_context_middleware(request: Request, call_next: Any) -> Any:
    req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]
    token = request_id_ctx.set(req_id)
    try:
        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response
    finally:
        request_id_ctx.reset(token)


register_exception_handlers(app)
app.include_router(api_v1_router)


@app.get("/health", tags=["health"])
def health_check() -> dict[str, Any]:
    db_ok = False
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
            db_ok = True
    except Exception:
        db_ok = False

    scanners = {s.name: s.available for s in detect_cli_scanners().values()}
    return {
        "status": "ok" if db_ok else "degraded",
        "service": settings.app_name,
        "version": "1.0.0",
        "database": "connected" if db_ok else "unreachable",
        "cli_scanners": scanners,
    }
