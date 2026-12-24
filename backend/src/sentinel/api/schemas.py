"""Versioned Pydantic API request/response schemas (/api/v1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SeverityLiteral = Literal["Critical", "High", "Medium", "Low", "Informational"]
PriorityLiteral = Literal["P1", "P2", "P3", "P4"]
FindingStatusLiteral = Literal["Open", "Triaged", "False Positive", "Accepted Risk", "Fixed", "Reopened"]
AssetTypeLiteral = Literal[
    "domain", "url", "host", "ip", "port", "service",
    "repository", "file", "package", "container", "cloud_resource",
]


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    is_archived: bool | None = None


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    name: str
    description: str
    is_archived: bool
    created_at: datetime
    updated_at: datetime


class ScopeCreate(BaseModel):
    project_id: str
    name: str = Field(min_length=1, max_length=128)
    allowed_targets: list[str] = Field(min_length=1)
    excluded_targets: list[str] = Field(default_factory=list)
    allow_private_local_lab: bool = False
    authorization_basis: str = Field(min_length=3, max_length=1000)
    attested_by: str = Field(default="local-owner", max_length=128)


class ScopeUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    allowed_targets: list[str] | None = Field(default=None, min_length=1)
    excluded_targets: list[str] | None = None
    allow_private_local_lab: bool | None = None
    authorization_basis: str | None = Field(default=None, min_length=3, max_length=1000)


class ScopeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    name: str
    allowed_targets: list[str]
    excluded_targets: list[str]
    allow_private_local_lab: bool
    authorization_basis: str
    attested_by: str
    attested_at: datetime


class AssetCreate(BaseModel):
    project_id: str
    asset_type: AssetTypeLiteral
    value: str = Field(min_length=1, max_length=512)
    discovery_source: str = Field(default="manual", max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetUpdate(BaseModel):
    asset_type: AssetTypeLiteral | None = None
    value: str | None = Field(default=None, min_length=1, max_length=512)
    metadata: dict[str, Any] | None = None
    criticality: Literal["critical", "high", "medium", "low", "unknown"] | None = None
    exposure: Literal["internet_facing", "internal", "local_only", "unknown"] | None = None
    tags: list[str] | None = None


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    asset_type: str
    value: str
    canonical_key: str
    discovery_source: str
    metadata_json: dict[str, Any] = Field(default_factory=dict)
    criticality: str = "unknown"
    exposure: str = "unknown"
    tags_json: list[str] = Field(default_factory=list)
    last_assessed_at: datetime | None = None
    first_seen: datetime
    last_seen: datetime


class ScanJobCreate(BaseModel):
    project_id: str
    scope_id: str
    adapter_id: str = Field(default="mock", max_length=64)
    target: str = Field(min_length=1, max_length=512)
    profile_id: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)
    initiated_via: Literal["web", "cli", "api"] = "api"


class ScanJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    scope_id: str
    profile_id: str | None
    adapter_id: str
    target: str
    status: str
    progress: int
    initiated_via: str
    is_mock: bool
    tool_version: str
    rules_version: str
    exit_code: int | None
    error_message: str | None
    isolation_disclosure: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class FindingStatusUpdate(BaseModel):
    status: FindingStatusLiteral


class FindingTriageUpdate(BaseModel):
    status: FindingStatusLiteral | None = None
    severity: SeverityLiteral | None = None
    priority: PriorityLiteral | None = None
    triage_notes: str | None = Field(default=None, max_length=4000)
    tags: list[str] | None = None
    assigned_to: str | None = Field(default=None, max_length=128)
    exploitability: Literal["known_exploited", "poc_available", "theoretical", "unlikely", "unknown"] | None = None
    remediation_due_at: datetime | None = None
    remediation_status: Literal["Pending", "In Progress", "Verified", "Deferred"] | None = None
    remediation_verified: bool | None = None


class FindingBulkStatusUpdate(BaseModel):
    finding_ids: list[str] = Field(min_length=1, max_length=200)
    status: FindingStatusLiteral


class FindingCommentCreate(BaseModel):
    body: str = Field(min_length=1, max_length=4000)
    author: str = Field(default="local-owner", max_length=128)


class FindingCommentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    finding_id: str
    author: str
    body: str
    created_at: datetime


class SarifImportRequest(BaseModel):
    project_id: str
    asset_value: str = Field(default="repo://imported-sarif", min_length=1, max_length=512)
    sarif: dict[str, Any]


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    asset_id: str | None
    latest_scan_job_id: str | None
    latest_evidence_id: str | None
    fingerprint: str
    source_tool: str
    source_rule_id: str
    title: str
    description: str
    endpoint_or_location: str
    source_severity: str
    severity: str
    category: str = "Web & API"
    priority: str = "P3"
    triage_notes: str = ""
    tags_json: list[str] = Field(default_factory=list)
    assigned_to: str = "local-owner"
    exploitability: str = "unknown"
    risk_score: float = 0.0
    risk_band: str = "Minimal"
    scoring_version: str = "sentinel-risk/v1.0"
    remediation_due_at: datetime | None = None
    remediation_status: str = "Pending"
    remediation_verified: bool = False
    confidence: str
    proof_status: str
    status: str
    remediation: str
    evidence_snippet: str
    is_mock: bool
    occurrence_count: int
    first_seen: datetime
    last_seen: datetime


class ReportCreate(BaseModel):
    project_id: str
    scan_job_id: str | None = None
    title: str = Field(min_length=1, max_length=256)
    format: Literal["json", "html"] = "json"


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    scan_job_id: str | None
    format: str
    title: str
    summary_json: dict[str, Any]
    created_at: datetime


class ExchangeCodeRequest(BaseModel):
    code: str = Field(min_length=16, max_length=256)


class VerifyFixRequest(BaseModel):
    note: str = Field(default="", max_length=2000)


class NotificationPreferencesUpdate(BaseModel):
    enabled_event_types: list[str] | None = None
    min_severity: SeverityLiteral | None = None


class ScheduleCreate(BaseModel):
    project_id: str
    scope_id: str
    name: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=512)
    scenario: str = Field(default="standard", max_length=64)
    frequency: Literal["once", "daily", "weekly"] = "daily"
    next_run_at: datetime | None = None
    adapter_id: str = Field(default="mock", max_length=64)


class ScheduleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    enabled: bool | None = None
    frequency: Literal["once", "daily", "weekly"] | None = None
    scenario: str | None = Field(default=None, max_length=64)
    next_run_at: datetime | None = None


class ScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    scope_id: str
    name: str
    adapter_id: str
    target: str
    scenario: str
    frequency: str
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None
    last_status: str
    last_job_id: str | None
    created_at: datetime
    updated_at: datetime

