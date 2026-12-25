"""Domain Pydantic v2 schemas for projects, scans, findings, feeds, policies, audit."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

PriorityTier = Literal["P1", "P2", "P3", "P4"]
TriageStatus = Literal["open", "in_progress", "mitigated", "accepted_risk", "false_positive"]


# --- Projects ---
class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=2000)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    is_archived: bool | None = None


class TierCounts(BaseModel):
    P1: int = 0
    P2: int = 0
    P3: int = 0
    P4: int = 0


class ProjectOut(BaseModel):
    id: int
    name: str
    description: str
    owner_id: int | None
    is_archived: bool
    created_at: datetime
    updated_at: datetime
    component_count: int = 0
    finding_count: int = 0
    tier_counts: TierCounts = Field(default_factory=TierCounts)
    last_scan_id: int | None = None
    last_scan_status: str | None = None
    last_scan_at: datetime | None = None


# --- Scans ---
class LocalPathScanRequest(BaseModel):
    project_id: int
    path: str = Field(min_length=1, max_length=1024)


class DockerScanRequest(BaseModel):
    project_id: int
    image_ref: str = Field(min_length=1, max_length=255)
    scanner: Literal["syft", "trivy"] = "syft"


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    project_name: str | None = None
    source_type: str
    source_ref: str
    status: str
    error_message: str | None = None
    component_count: int
    finding_count: int
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    created_by: int | None = None


# --- Findings ---
class FindingUpdate(BaseModel):
    triage_status: TriageStatus
    triage_note: str = Field(default="", max_length=4000)


class BulkTriageRequest(BaseModel):
    finding_ids: list[int] = Field(min_length=1, max_length=500)
    triage_status: TriageStatus
    triage_note: str = Field(default="", max_length=4000)


class FindingOut(BaseModel):
    id: int
    project_id: int
    project_name: str
    scan_id: int
    component_id: int
    ecosystem: str
    component_name: str
    component_version: str
    purl: str | None
    source_file: str
    vulnerability_id: int
    osv_id: str
    cve_id: str | None
    summary: str
    severity: str
    cvss_score: float | None
    epss_score: float | None
    is_kev: bool
    references: list[str]
    priority_tier: PriorityTier
    priority_reason: str
    triage_status: TriageStatus
    triage_note: str
    created_at: datetime
    updated_at: datetime


class KevDetailOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: str
    due_date: str
    short_description: str
    known_ransomware_campaign_use: str
    synced_at: datetime


class FindingDetailOut(FindingOut):
    kev_entry: KevDetailOut | None = None


# --- Components ---
class ComponentOut(BaseModel):
    id: int
    scan_id: int
    project_id: int
    project_name: str
    ecosystem: str
    name: str
    version: str
    purl: str | None
    source_file: str
    finding_count: int = 0


# --- Feeds ---
class FeedSyncLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    feed_name: str
    status: str
    records_processed: int
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None


# --- Risk Policies ---
class RiskPolicyBase(BaseModel):
    p1_epss_threshold: float = Field(ge=0.0, le=1.0, default=0.70)
    p2_epss_threshold: float = Field(ge=0.0, le=1.0, default=0.30)
    p1_cvss_threshold: float = Field(ge=0.0, le=10.0, default=9.0)
    p2_cvss_threshold: float = Field(ge=0.0, le=10.0, default=7.0)
    kev_auto_p1: bool = True

    @model_validator(mode="after")
    def validate_ordering(self) -> RiskPolicyBase:
        if self.p2_epss_threshold > self.p1_epss_threshold:
            raise ValueError("p2_epss_threshold must be less than or equal to p1_epss_threshold.")
        if self.p2_cvss_threshold > self.p1_cvss_threshold:
            raise ValueError("p2_cvss_threshold must be less than or equal to p1_cvss_threshold.")
        return self


class RiskPolicyCreate(RiskPolicyBase):
    name: str = Field(min_length=2, max_length=120)
    activate: bool = False


class RiskPolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    p1_epss_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    p2_epss_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    p1_cvss_threshold: float | None = Field(default=None, ge=0.0, le=10.0)
    p2_cvss_threshold: float | None = Field(default=None, ge=0.0, le=10.0)
    kev_auto_p1: bool | None = None
    reprioritize: bool = True


class RiskPolicySimulateRequest(RiskPolicyBase):
    project_id: int | None = None


class RiskPolicyOut(RiskPolicyBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    is_active: bool
    updated_by: int | None
    updated_at: datetime


# --- Audit Logs ---
class AuditLogOut(BaseModel):
    id: int
    user_id: int | None
    user_email: str | None
    action: str
    resource_type: str
    resource_id: str
    details: dict[str, Any]
    created_at: datetime
