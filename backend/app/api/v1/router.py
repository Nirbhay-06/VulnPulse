"""Aggregate v1 API router."""

from fastapi import APIRouter

from app.api.v1 import (
    audit,
    auth,
    components,
    dashboard,
    exports,
    feeds,
    findings,
    policies,
    projects,
    scans,
    system,
    users,
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth.router)
api_v1_router.include_router(users.router)
api_v1_router.include_router(dashboard.router)
api_v1_router.include_router(projects.router)
api_v1_router.include_router(scans.router)
api_v1_router.include_router(findings.router)
api_v1_router.include_router(components.router)
api_v1_router.include_router(feeds.router)
api_v1_router.include_router(policies.router)
api_v1_router.include_router(exports.router)
api_v1_router.include_router(audit.router)
api_v1_router.include_router(system.router)
