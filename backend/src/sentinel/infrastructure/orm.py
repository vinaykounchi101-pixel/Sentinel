"""Relational ORM models aligned with Sentinel Blueprint v0.3.1 Data Architecture.

Portable across SQLite (local Stage 1) and PostgreSQL (future Profile B/C):
uses standard SQLAlchemy types and JSON columns with no SQLite-only SQL.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentinel.infrastructure.database import Base


def _new_id() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ProjectORM(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    scopes: Mapped[list[ScopeORM]] = relationship(back_populates="project", cascade="all, delete-orphan")
    assets: Mapped[list[AssetORM]] = relationship(back_populates="project", cascade="all, delete-orphan")
    scan_jobs: Mapped[list[ScanJobORM]] = relationship(back_populates="project", cascade="all, delete-orphan")
    findings: Mapped[list[FindingORM]] = relationship(back_populates="project", cascade="all, delete-orphan")


class ScopeORM(Base):
    __tablename__ = "scopes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    allowed_targets: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    excluded_targets: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    allow_private_local_lab: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorization_basis: Mapped[str] = mapped_column(Text, nullable=False)
    attested_by: Mapped[str] = mapped_column(String(128), default="local-owner", nullable=False)
    attested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    project: Mapped[ProjectORM] = relationship(back_populates="scopes")


class AssetORM(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("project_id", "canonical_key", name="uq_asset_project_canonical"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    canonical_key: Mapped[str] = mapped_column(String(600), nullable=False)
    discovery_source: Mapped[str] = mapped_column(String(64), default="manual", nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    project: Mapped[ProjectORM] = relationship(back_populates="assets")


class ScanProfileORM(Base):
    __tablename__ = "scan_profiles"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    adapter_id: Mapped[str] = mapped_column(String(64), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="passive", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    options_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_mock: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ScannerAdapterORM(Base):
    __tablename__ = "scanner_adapters"

    adapter_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    adapter_version: Mapped[str] = mapped_column(String(32), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(64), default="mock", nullable=False)
    is_mock: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    capabilities_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    license_note: Mapped[str] = mapped_column(String(256), default="", nullable=False)


class ScanJobORM(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id", ondelete="RESTRICT"), nullable=False, index=True)
    profile_id: Mapped[str | None] = mapped_column(ForeignKey("scan_profiles.id", ondelete="SET NULL"), nullable=True)
    adapter_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="Queued", nullable=False, index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    initiated_via: Mapped[str] = mapped_column(String(32), default="api", nullable=False)  # web | cli | api
    is_mock: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    tool_version: Mapped[str] = mapped_column(String(64), default="mock-1.0.0", nullable=False)
    rules_version: Mapped[str] = mapped_column(String(64), default="synthetic-v1", nullable=False)
    options_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    isolation_disclosure: Mapped[str] = mapped_column(
        String(256),
        default="Stage 1 mock adapter (in-process/simulated; no real scanner executed).",
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    project: Mapped[ProjectORM] = relationship(back_populates="scan_jobs")


class EvidenceArtifactORM(Base):
    __tablename__ = "evidence_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_tier: Mapped[str] = mapped_column(String(48), default="redacted_original", nullable=False)
    redaction_status: Mapped[str] = mapped_column(String(32), default="redacted", nullable=False)
    mime_type: Mapped[str] = mapped_column(String(64), default="application/json", nullable=False)
    relative_path: Mapped[str] = mapped_column(String(512), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class FindingORM(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint", name="uq_finding_project_fingerprint"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    latest_scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    latest_evidence_id: Mapped[str | None] = mapped_column(
        ForeignKey("evidence_artifacts.id", ondelete="SET NULL"), nullable=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_tool: Mapped[str] = mapped_column(String(64), nullable=False)
    source_rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    endpoint_or_location: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    source_severity: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[str] = mapped_column(String(32), default="Medium", nullable=False)
    proof_status: Mapped[str] = mapped_column(String(32), default="Heuristic", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="Open", nullable=False, index=True)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence_snippet: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_mock: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    project: Mapped[ProjectORM] = relationship(back_populates="findings")


class SourceFindingORM(Base):
    __tablename__ = "source_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id: Mapped[str | None] = mapped_column(
        ForeignKey("evidence_artifacts.id", ondelete="SET NULL"), nullable=True
    )
    adapter_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    redacted_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ReportORM(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_job_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    format: Mapped[str] = mapped_column(String(16), default="json", nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AuditEventORM(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    actor: Mapped[str] = mapped_column(String(128), default="local-owner", nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    project_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
