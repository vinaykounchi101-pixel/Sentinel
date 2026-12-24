"""Shared Sentinel application services (single source of truth for Web UI, CLI, and API)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinel.domain.enums import FindingStatus, validate_finding_transition
from sentinel.domain.fingerprints import canonicalize_asset_key
from sentinel.infrastructure.orm import (
    AssetORM,
    AuditEventORM,
    EvidenceArtifactORM,
    FindingORM,
    ProjectORM,
    ReportORM,
    ScanJobORM,
    ScanProfileORM,
    ScopeORM,
)
from sentinel.security.redaction import redact_text, redact_value
from sentinel.security.scope import NetworkTargetPolicy, validate_target_for_scope


def _audit(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str = "",
    project_id: str | None = None,
    actor: str = "local-owner",
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditEventORM(
            actor=actor,
            action=action,
            project_id=project_id,
            resource_type=resource_type,
            resource_id=resource_id,
            details_json=redact_value(details or {}),
        )
    )


def seed_default_profiles(db: Session) -> None:
    defaults = [
        {
            "name": "Mock Passive Web Assessment",
            "adapter_id": "mock",
            "mode": "passive",
            "description": "Synthetic Stage 1 mock web assessment (no real scanner executed).",
            "options_json": {"scenario": "standard"},
            "is_mock": True,
        },
        {
            "name": "Mock Redaction Canary Test",
            "adapter_id": "mock",
            "mode": "passive",
            "description": "Emits synthetic cookies/tokens/extracted-results to verify pre-persistence redaction.",
            "options_json": {"scenario": "canary_secret"},
            "is_mock": True,
        },
    ]
    for item in defaults:
        exists = db.scalar(select(ScanProfileORM).where(ScanProfileORM.name == item["name"]))
        if exists is None:
            db.add(ScanProfileORM(**item))
    db.commit()


def create_project(db: Session, *, name: str, description: str = "") -> ProjectORM:
    project = ProjectORM(name=redact_text(name.strip()), description=redact_text(description.strip()))
    db.add(project)
    db.flush()
    _audit(
        db,
        action="project.created",
        resource_type="project",
        resource_id=project.id,
        project_id=project.id,
        details={"name": project.name},
    )
    db.commit()
    db.refresh(project)
    return project


def archive_project(db: Session, project_id: str) -> ProjectORM:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    project.is_archived = True
    _audit(db, action="project.archived", resource_type="project", resource_id=project.id, project_id=project.id)
    db.commit()
    db.refresh(project)
    return project


def create_scope(
    db: Session,
    *,
    project_id: str,
    name: str,
    allowed_targets: list[str],
    excluded_targets: list[str],
    allow_private_local_lab: bool,
    authorization_basis: str,
    attested_by: str = "local-owner",
) -> ScopeORM:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    if project.is_archived:
        raise ValueError("Cannot add scope to an archived project.")
    if not authorization_basis.strip():
        raise ValueError("Authorization basis attestation is required.")

    safe_allowed = [redact_text(t.strip()) for t in allowed_targets if t.strip()]
    safe_excluded = [redact_text(t.strip()) for t in excluded_targets if t.strip()]
    scope = ScopeORM(
        project_id=project_id,
        name=redact_text(name.strip()),
        allowed_targets=safe_allowed,
        excluded_targets=safe_excluded,
        allow_private_local_lab=allow_private_local_lab,
        authorization_basis=redact_text(authorization_basis.strip()),
        attested_by=redact_text(attested_by.strip() or "local-owner"),
    )
    db.add(scope)
    db.flush()
    _audit(
        db,
        action="scope.created",
        resource_type="scope",
        resource_id=scope.id,
        project_id=project_id,
        details={
            "name": scope.name,
            "allow_private_local_lab": scope.allow_private_local_lab,
            "allowed_count": len(scope.allowed_targets),
        },
    )
    db.commit()
    db.refresh(scope)
    return scope


def create_asset(
    db: Session,
    *,
    project_id: str,
    asset_type: str,
    value: str,
    discovery_source: str = "manual",
) -> AssetORM:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    safe_value = redact_text(value.strip())
    canonical = canonicalize_asset_key(asset_type, safe_value)
    existing = db.scalar(
        select(AssetORM).where(AssetORM.project_id == project_id, AssetORM.canonical_key == canonical)
    )
    if existing is not None:
        existing.last_seen = datetime.now(timezone.utc)
        db.commit()
        db.refresh(existing)
        return existing

    asset = AssetORM(
        project_id=project_id,
        asset_type=asset_type,
        value=safe_value,
        canonical_key=canonical,
        discovery_source=redact_text(discovery_source),
    )
    db.add(asset)
    db.flush()
    _audit(
        db,
        action="asset.created",
        resource_type="asset",
        resource_id=asset.id,
        project_id=project_id,
        details={"asset_type": asset_type, "value": safe_value},
    )
    db.commit()
    db.refresh(asset)
    return asset


def prepare_scan_job(
    db: Session,
    *,
    project_id: str,
    scope_id: str,
    adapter_id: str,
    target: str,
    profile_id: str | None = None,
    options: dict[str, Any] | None = None,
    initiated_via: str = "api",
) -> ScanJobORM:
    """Validate project, scope, SSRF/IP policy, and Stage 1 mock-only rule before creating job."""
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    if project.is_archived:
        raise ValueError("Cannot launch scans in an archived project.")

    scope = db.get(ScopeORM, scope_id)
    if scope is None or scope.project_id != project_id:
        raise LookupError("Scope not found for this project.")

    if adapter_id != "mock":
        raise PermissionError(
            f"Adapter {adapter_id!r} is disabled in Stage 1. Only 'mock' adapter is allowed."
        )

    # Strict scope + DNS + SSRF/private/metadata IP enforcement (SRS-PROJ-004/005, SRS-NFR-SEC-006)
    policy = NetworkTargetPolicy(
        allowed_targets=list(scope.allowed_targets),
        excluded_targets=list(scope.excluded_targets),
        allow_private_local_lab=scope.allow_private_local_lab,
    )
    # Validate raw target in memory first; redact BEFORE persisting to DB/audit.
    policy.resolve_and_pin_target(target)
    safe_target = redact_text(target.strip())

    merged_options: dict[str, Any] = {}
    if profile_id:
        profile = db.get(ScanProfileORM, profile_id)
        if profile:
            merged_options.update(redact_value(profile.options_json or {}))
    if options:
        merged_options.update(redact_value(options))
    # Never persist or honor user-controlled synchronous execution flags
    merged_options.pop("run_sync", None)

    job = ScanJobORM(
        project_id=project_id,
        scope_id=scope_id,
        profile_id=profile_id,
        adapter_id=adapter_id,
        target=safe_target,
        status="Queued",
        progress=0,
        initiated_via=initiated_via,
        is_mock=True,
        options_json=merged_options,
    )
    db.add(job)
    db.flush()
    _audit(
        db,
        action="scan_job.created",
        resource_type="scan_job",
        resource_id=job.id,
        project_id=project_id,
        details={"adapter_id": adapter_id, "target": job.target, "initiated_via": initiated_via},
    )
    db.commit()
    db.refresh(job)
    return job


def update_finding_status(db: Session, finding_id: str, new_status: str) -> FindingORM:
    finding = db.get(FindingORM, finding_id)
    if finding is None:
        raise LookupError("Finding not found.")
    current = FindingStatus(finding.status)
    target = FindingStatus(new_status)
    if not validate_finding_transition(current, target):
        raise ValueError(f"Invalid finding status transition: {current.value} -> {target.value}")
    finding.status = target.value
    finding.last_seen = datetime.now(timezone.utc)
    _audit(
        db,
        action="finding.status_updated",
        resource_type="finding",
        resource_id=finding.id,
        project_id=finding.project_id,
        details={"from": current.value, "to": target.value},
    )
    db.commit()
    db.refresh(finding)
    return finding


def create_report(db: Session, *, project_id: str, scan_job_id: str | None, title: str, fmt: str = "json") -> ReportORM:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")

    q = select(FindingORM).where(FindingORM.project_id == project_id)
    if scan_job_id:
        q = q.where(FindingORM.latest_scan_job_id == scan_job_id)
    findings = db.scalars(q).all()

    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1

    summary = {
        "project_id": project_id,
        "project_name": project.name,
        "scan_job_id": scan_job_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "severity_counts": by_severity,
        "is_mock_data": True,
        "tool_version": "mock-1.0.0",
        "isolation_disclosure": (
            "Stage 1 foundation — mock adapter only. No real scanner binaries executed. "
            "Windows Job Objects provide resource containment, not security isolation."
        ),
        "evidence_policy": "Redacted-only default (Tier 1 redacted original-format + Tier 2 normalized findings).",
    }
    report = ReportORM(
        project_id=project_id,
        scan_job_id=scan_job_id,
        format=fmt,
        title=redact_text(title.strip()),
        summary_json=redact_value(summary),
    )
    db.add(report)
    db.flush()
    _audit(
        db,
        action="report.created",
        resource_type="report",
        resource_id=report.id,
        project_id=project_id,
        details={"format": fmt, "total_findings": len(findings)},
    )
    db.commit()
    db.refresh(report)
    return report


def get_dashboard_summary(db: Session) -> dict[str, Any]:
    projects_count = db.scalar(select(func.count(ProjectORM.id))) or 0
    assets_count = db.scalar(select(func.count(AssetORM.id))) or 0
    jobs_count = db.scalar(select(func.count(ScanJobORM.id))) or 0
    active_jobs = (
        db.scalar(select(func.count(ScanJobORM.id)).where(ScanJobORM.status.in_(["Queued", "Running"]))) or 0
    )
    findings_count = db.scalar(select(func.count(FindingORM.id))) or 0
    artifacts_count = db.scalar(select(func.count(EvidenceArtifactORM.id))) or 0

    sev_rows = db.execute(
        select(FindingORM.severity, func.count(FindingORM.id)).group_by(FindingORM.severity)
    ).all()
    severity_distribution = {sev: count for sev, count in sev_rows}

    job_rows = db.execute(
        select(ScanJobORM.status, func.count(ScanJobORM.id)).group_by(ScanJobORM.status)
    ).all()
    job_status_counts = {status: count for status, count in job_rows}

    recent_audit = db.scalars(
        select(AuditEventORM).order_by(AuditEventORM.created_at.desc()).limit(10)
    ).all()

    return {
        "counts": {
            "projects": projects_count,
            "assets": assets_count,
            "jobs": jobs_count,
            "active_jobs": active_jobs,
            "findings": findings_count,
            "evidence_artifacts": artifacts_count,
        },
        "severity_distribution": severity_distribution,
        "job_status_counts": job_status_counts,
        "recent_activity": [
            {
                "id": e.id,
                "action": e.action,
                "actor": e.actor,
                "resource_type": e.resource_type,
                "resource_id": e.resource_id,
                "created_at": e.created_at.isoformat(),
                "details": e.details_json,
            }
            for e in recent_audit
        ],
    }
