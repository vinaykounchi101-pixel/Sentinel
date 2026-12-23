"""Versioned Pydantic API request/response schemas (/api/v1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)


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
    asset_type: Literal[
        "domain", "url", "host", "ip", "port", "service",
        "repository", "file", "package", "container", "cloud_resource",
    ]
    value: str = Field(min_length=1, max_length=512)
    discovery_source: str = Field(default="manual", max_length=64)


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    asset_type: str
    value: str
    canonical_key: str
    discovery_source: str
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
    status: Literal["Open", "Triaged", "False Positive", "Accepted Risk", "Fixed", "Reopened"]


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
