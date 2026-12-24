"""Shared Sentinel application services (single source of truth for Web UI, CLI, and API)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from sentinel.domain.enums import FindingStatus, validate_finding_transition
from sentinel.domain.fingerprints import canonicalize_asset_key, compute_finding_fingerprint
from sentinel.domain.risk_scoring import calculate_finding_risk
from sentinel.infrastructure.orm import (
    AssetORM,
    AuditEventORM,
    EvidenceArtifactORM,
    FindingCommentORM,
    FindingORM,
    FindingStatusHistoryORM,
    ProjectORM,
    ReportORM,
    ScanJobORM,
    ScanProfileORM,
    ScopeORM,
    SourceFindingORM,
)
from sentinel.security.redaction import redact_text, redact_value
from sentinel.security.scope import NetworkTargetPolicy
from sentinel.workers.sarif import parse_sarif_payload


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
            "description": "Synthetic Stage 2 mock web & API assessment (no real scanner executed).",
            "options_json": {"scenario": "web_api"},
            "is_mock": True,
        },
        {
            "name": "Mock Code Security Assessment",
            "adapter_id": "mock",
            "mode": "passive",
            "description": "Synthetic SAST-style code security findings (no Semgrep executed).",
            "options_json": {"scenario": "code_security"},
            "is_mock": True,
        },
        {
            "name": "Mock Dependency Security Assessment",
            "adapter_id": "mock",
            "mode": "passive",
            "description": "Synthetic SCA-style dependency findings (no Trivy/OSV executed).",
            "options_json": {"scenario": "dependency_security"},
            "is_mock": True,
        },
        {
            "name": "Mock SARIF Import Sample",
            "adapter_id": "mock",
            "mode": "passive",
            "description": "Representative SARIF 2.1.0 normalized findings with XSS payload escaping demo.",
            "options_json": {"scenario": "sarif_sample"},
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


# --- Projects ---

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


def update_project(
    db: Session,
    project_id: str,
    *,
    name: str | None = None,
    description: str | None = None,
    is_archived: bool | None = None,
) -> ProjectORM:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    if name is not None:
        project.name = redact_text(name.strip())
    if description is not None:
        project.description = redact_text(description.strip())
    if is_archived is not None:
        project.is_archived = bool(is_archived)
    project.updated_at = datetime.now(timezone.utc)
    _audit(
        db,
        action="project.updated",
        resource_type="project",
        resource_id=project.id,
        project_id=project.id,
        details={"name": project.name, "is_archived": project.is_archived},
    )
    db.commit()
    db.refresh(project)
    return project


def archive_project(db: Session, project_id: str) -> ProjectORM:
    return update_project(db, project_id, is_archived=True)


def delete_project(db: Session, project_id: str) -> None:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    name = project.name
    # Delete scan jobs first to satisfy RESTRICT FK on scopes.id during project cascade
    for job in db.scalars(select(ScanJobORM).where(ScanJobORM.project_id == project_id)).all():
        db.delete(job)
    db.flush()
    db.delete(project)
    _audit(
        db,
        action="project.deleted",
        resource_type="project",
        resource_id=project_id,
        project_id=None,
        details={"name": name},
    )
    db.commit()


def get_project_overview(db: Session, project_id: str) -> dict[str, Any]:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    scopes_count = db.scalar(select(func.count(ScopeORM.id)).where(ScopeORM.project_id == project_id)) or 0
    assets_count = db.scalar(select(func.count(AssetORM.id)).where(AssetORM.project_id == project_id)) or 0
    jobs_count = db.scalar(select(func.count(ScanJobORM.id)).where(ScanJobORM.project_id == project_id)) or 0
    findings_count = db.scalar(select(func.count(FindingORM.id)).where(FindingORM.project_id == project_id)) or 0
    recent_jobs = db.scalars(
        select(ScanJobORM)
        .where(ScanJobORM.project_id == project_id)
        .order_by(ScanJobORM.created_at.desc())
        .limit(10)
    ).all()
    return {
        "project": {
            "id": project.id,
            "name": project.name,
            "description": project.description,
            "is_archived": project.is_archived,
            "created_at": project.created_at.isoformat(),
            "updated_at": project.updated_at.isoformat(),
        },
        "counts": {
            "scopes": scopes_count,
            "assets": assets_count,
            "jobs": jobs_count,
            "findings": findings_count,
        },
        "recent_jobs": [
            {
                "id": j.id,
                "target": j.target,
                "status": j.status,
                "initiated_via": j.initiated_via,
                "scenario": (j.options_json or {}).get("scenario", "standard"),
                "created_at": j.created_at.isoformat(),
            }
            for j in recent_jobs
        ],
    }


# --- Scopes ---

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


def update_scope(
    db: Session,
    scope_id: str,
    *,
    name: str | None = None,
    allowed_targets: list[str] | None = None,
    excluded_targets: list[str] | None = None,
    allow_private_local_lab: bool | None = None,
    authorization_basis: str | None = None,
) -> ScopeORM:
    scope = db.get(ScopeORM, scope_id)
    if scope is None:
        raise LookupError("Scope not found.")
    if name is not None:
        scope.name = redact_text(name.strip())
    if allowed_targets is not None:
        cleaned = [redact_text(t.strip()) for t in allowed_targets if t.strip()]
        if not cleaned:
            raise ValueError("At least one allowed target is required.")
        scope.allowed_targets = cleaned
    if excluded_targets is not None:
        scope.excluded_targets = [redact_text(t.strip()) for t in excluded_targets if t.strip()]
    if allow_private_local_lab is not None:
        scope.allow_private_local_lab = bool(allow_private_local_lab)
    if authorization_basis is not None:
        scope.authorization_basis = redact_text(authorization_basis.strip())
    _audit(
        db,
        action="scope.updated",
        resource_type="scope",
        resource_id=scope.id,
        project_id=scope.project_id,
        details={"name": scope.name, "allow_private_local_lab": scope.allow_private_local_lab},
    )
    db.commit()
    db.refresh(scope)
    return scope


def delete_scope(db: Session, scope_id: str) -> None:
    scope = db.get(ScopeORM, scope_id)
    if scope is None:
        raise LookupError("Scope not found.")
    job_count = db.scalar(select(func.count(ScanJobORM.id)).where(ScanJobORM.scope_id == scope_id)) or 0
    if job_count > 0:
        raise ValueError("Cannot delete a scope that is referenced by existing scan jobs.")
    pid = scope.project_id
    name = scope.name
    db.delete(scope)
    _audit(db, action="scope.deleted", resource_type="scope", resource_id=scope_id, project_id=pid, details={"name": name})
    db.commit()


# --- Assets ---

def create_asset(
    db: Session,
    *,
    project_id: str,
    asset_type: str,
    value: str,
    discovery_source: str = "manual",
    metadata: dict[str, Any] | None = None,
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
        metadata_json=redact_value(metadata or {}),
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


def update_asset(
    db: Session,
    asset_id: str,
    *,
    asset_type: str | None = None,
    value: str | None = None,
    metadata: dict[str, Any] | None = None,
    criticality: str | None = None,
    exposure: str | None = None,
    tags: list[str] | None = None,
) -> AssetORM:
    asset = db.get(AssetORM, asset_id)
    if asset is None:
        raise LookupError("Asset not found.")
    next_type = asset_type if asset_type is not None else asset.asset_type
    next_val = redact_text(value.strip()) if value is not None else asset.value
    canonical = canonicalize_asset_key(next_type, next_val)
    conflict = db.scalar(
        select(AssetORM).where(
            AssetORM.project_id == asset.project_id,
            AssetORM.canonical_key == canonical,
            AssetORM.id != asset.id,
        )
    )
    if conflict is not None:
        raise ValueError("Another asset with the same type and value already exists in this project.")
    asset.asset_type = next_type
    asset.value = next_val
    asset.canonical_key = canonical
    if metadata is not None:
        asset.metadata_json = redact_value(metadata)
    if criticality is not None:
        asset.criticality = criticality
    if exposure is not None:
        asset.exposure = exposure
    if tags is not None:
        asset.tags_json = [redact_text(t.strip())[:48] for t in tags if t.strip()][:20]
    asset.last_seen = datetime.now(timezone.utc)
    # Recalculate active finding risk scores when criticality/exposure changes
    if criticality is not None or exposure is not None:
        for f in db.scalars(select(FindingORM).where(FindingORM.asset_id == asset.id)).all():
            expl = calculate_finding_risk(
                severity=f.severity,
                confidence=f.confidence,
                status=f.status,
                occurrence_count=f.occurrence_count,
                asset_criticality=asset.criticality,
                asset_exposure=asset.exposure,
                exploitability=f.exploitability,
            )
            f.risk_score = expl.score
            f.risk_band = expl.band
            f.scoring_version = expl.scoring_version
    _audit(
        db,
        action="asset.updated",
        resource_type="asset",
        resource_id=asset.id,
        project_id=asset.project_id,
        details={"asset_type": asset.asset_type, "value": asset.value, "criticality": asset.criticality, "exposure": asset.exposure},
    )
    db.commit()
    db.refresh(asset)
    return asset


def delete_asset(db: Session, asset_id: str) -> None:
    asset = db.get(AssetORM, asset_id)
    if asset is None:
        raise LookupError("Asset not found.")
    pid = asset.project_id
    val = asset.value
    db.delete(asset)
    _audit(db, action="asset.deleted", resource_type="asset", resource_id=asset_id, project_id=pid, details={"value": val})
    db.commit()


# --- Jobs ---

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
    """Validate project, scope, SSRF/IP policy, and Stage 1/2 mock-only rule before creating job."""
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
            f"Adapter {adapter_id!r} is disabled. Only 'mock' adapter is allowed until isolation & egress gates pass."
        )

    # Strict control-plane pre-validation (NOT connection-time transport enforcement).
    policy = NetworkTargetPolicy(
        allowed_targets=list(scope.allowed_targets),
        excluded_targets=list(scope.excluded_targets),
        allow_private_local_lab=scope.allow_private_local_lab,
    )
    policy.resolve_and_pin_target(target)
    safe_target = redact_text(target.strip())

    merged_options: dict[str, Any] = {}
    if profile_id:
        profile = db.get(ScanProfileORM, profile_id)
        if profile:
            merged_options.update(redact_value(profile.options_json or {}))
    if options:
        merged_options.update(redact_value(options))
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
        isolation_disclosure=(
            "Stage 2 mock-only supervised subprocess. Job Objects provide containment only, "
            "not security isolation. No real scanner executed."
        ),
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


# --- Findings & Triage ---

def update_finding_status(db: Session, finding_id: str, new_status: str) -> FindingORM:
    return update_finding_triage(db, finding_id, status=new_status)


def update_finding_triage(
    db: Session,
    finding_id: str,
    *,
    status: str | None = None,
    severity: str | None = None,
    priority: str | None = None,
    triage_notes: str | None = None,
    tags: list[str] | None = None,
    assigned_to: str | None = None,
    exploitability: str | None = None,
    remediation_due_at: datetime | None = None,
    remediation_status: str | None = None,
    remediation_verified: bool | None = None,
) -> FindingORM:
    finding = db.get(FindingORM, finding_id)
    if finding is None:
        raise LookupError("Finding not found.")
    changes: dict[str, Any] = {}
    if status is not None:
        current = FindingStatus(finding.status)
        target = FindingStatus(status)
        if not validate_finding_transition(current, target):
            raise ValueError(f"Invalid finding status transition: {current.value} -> {target.value}")
        changes["status"] = {"from": current.value, "to": target.value}
        finding.status = target.value
        db.add(
            FindingStatusHistoryORM(
                finding_id=finding.id,
                previous_status=current.value,
                new_status=target.value,
                actor="local-owner",
                origin="manual",
                reason=redact_text((triage_notes or "").strip()),
            )
        )
    if severity is not None:
        changes["severity"] = {"from": finding.severity, "to": severity}
        finding.severity = severity
    if priority is not None:
        changes["priority"] = {"from": finding.priority, "to": priority}
        finding.priority = priority
    if triage_notes is not None:
        safe_notes = redact_text(triage_notes.strip())
        changes["triage_notes_updated"] = True
        finding.triage_notes = safe_notes
    if tags is not None:
        finding.tags_json = [redact_text(t.strip())[:48] for t in tags if t.strip()][:20]
        changes["tags_updated"] = True
    if assigned_to is not None:
        finding.assigned_to = redact_text(assigned_to.strip() or "local-owner")
        changes["assigned_to"] = finding.assigned_to
    if exploitability is not None:
        finding.exploitability = exploitability
        changes["exploitability"] = exploitability
    if remediation_due_at is not None:
        finding.remediation_due_at = remediation_due_at
        changes["remediation_due_at"] = remediation_due_at.isoformat()
    if remediation_status is not None:
        finding.remediation_status = remediation_status
        changes["remediation_status"] = remediation_status
    if remediation_verified is not None:
        finding.remediation_verified = bool(remediation_verified)
        changes["remediation_verified"] = finding.remediation_verified
    asset = db.get(AssetORM, finding.asset_id) if finding.asset_id else None
    expl = calculate_finding_risk(
        severity=finding.severity,
        confidence=finding.confidence,
        status=finding.status,
        occurrence_count=finding.occurrence_count,
        asset_criticality=asset.criticality if asset else "unknown",
        asset_exposure=asset.exposure if asset else "unknown",
        exploitability=finding.exploitability,
    )
    finding.risk_score = expl.score
    finding.risk_band = expl.band
    finding.scoring_version = expl.scoring_version
    finding.last_seen = datetime.now(timezone.utc)
    _audit(
        db,
        action="finding.triaged" if len(changes) > 1 or "status" not in changes else "finding.status_updated",
        resource_type="finding",
        resource_id=finding.id,
        project_id=finding.project_id,
        details=changes,
    )
    db.commit()
    db.refresh(finding)
    return finding


def bulk_update_finding_status(
    db: Session,
    *,
    finding_ids: list[str],
    new_status: str,
) -> dict[str, Any]:
    updated: list[str] = []
    skipped: list[dict[str, str]] = []
    target = FindingStatus(new_status)
    for fid in finding_ids:
        finding = db.get(FindingORM, fid)
        if finding is None:
            skipped.append({"id": fid, "reason": "not_found"})
            continue
        current = FindingStatus(finding.status)
        if not validate_finding_transition(current, target):
            skipped.append({"id": fid, "reason": f"invalid_transition:{current.value}->{target.value}"})
            continue
        finding.status = target.value
        finding.last_seen = datetime.now(timezone.utc)
        db.add(
            FindingStatusHistoryORM(
                finding_id=finding.id,
                previous_status=current.value,
                new_status=target.value,
                actor="local-owner",
                origin="manual",
                reason="Bulk status update",
            )
        )
        _audit(
            db,
            action="finding.status_updated",
            resource_type="finding",
            resource_id=finding.id,
            project_id=finding.project_id,
            details={"from": current.value, "to": target.value, "bulk": True},
        )
        updated.append(fid)
    db.commit()
    return {"updated": updated, "skipped": skipped}


def add_finding_comment(
    db: Session,
    *,
    finding_id: str,
    body: str,
    author: str = "local-owner",
) -> FindingCommentORM:
    finding = db.get(FindingORM, finding_id)
    if finding is None:
        raise LookupError("Finding not found.")
    comment = FindingCommentORM(
        finding_id=finding.id,
        author=redact_text(author.strip() or "local-owner"),
        body=redact_text(body.strip()),
    )
    db.add(comment)
    db.flush()
    _audit(
        db,
        action="finding.comment_added",
        resource_type="finding",
        resource_id=finding.id,
        project_id=finding.project_id,
        details={"comment_id": comment.id},
    )
    db.commit()
    db.refresh(comment)
    return comment


def get_finding_detail(db: Session, finding_id: str) -> dict[str, Any]:
    finding = db.get(FindingORM, finding_id)
    if finding is None:
        raise LookupError("Finding not found.")
    asset = db.get(AssetORM, finding.asset_id) if finding.asset_id else None
    evidence = db.get(EvidenceArtifactORM, finding.latest_evidence_id) if finding.latest_evidence_id else None
    comments = db.scalars(
        select(FindingCommentORM)
        .where(FindingCommentORM.finding_id == finding.id)
        .order_by(FindingCommentORM.created_at.asc())
    ).all()
    sources = db.scalars(
        select(SourceFindingORM)
        .where(SourceFindingORM.finding_id == finding.id)
        .order_by(SourceFindingORM.observed_at.desc())
        .limit(20)
    ).all()
    audit = db.scalars(
        select(AuditEventORM)
        .where(AuditEventORM.resource_id == finding.id)
        .order_by(AuditEventORM.created_at.desc())
        .limit(25)
    ).all()
    related = db.scalars(
        select(FindingORM)
        .where(
            FindingORM.project_id == finding.project_id,
            FindingORM.id != finding.id,
            or_(
                FindingORM.category == finding.category,
                FindingORM.asset_id == finding.asset_id,
            ),
        )
        .order_by(FindingORM.last_seen.desc())
        .limit(10)
    ).all()
    return {
        "finding": {
            "id": finding.id,
            "project_id": finding.project_id,
            "asset_id": finding.asset_id,
            "latest_scan_job_id": finding.latest_scan_job_id,
            "latest_evidence_id": finding.latest_evidence_id,
            "fingerprint": finding.fingerprint,
            "source_tool": finding.source_tool,
            "source_rule_id": finding.source_rule_id,
            "title": finding.title,
            "description": finding.description,
            "endpoint_or_location": finding.endpoint_or_location,
            "source_severity": finding.source_severity,
            "severity": finding.severity,
            "category": finding.category,
            "priority": finding.priority,
            "triage_notes": finding.triage_notes,
            "confidence": finding.confidence,
            "proof_status": finding.proof_status,
            "status": finding.status,
            "remediation": finding.remediation,
            "evidence_snippet": finding.evidence_snippet,
            "is_mock": finding.is_mock,
            "occurrence_count": finding.occurrence_count,
            "first_seen": finding.first_seen.isoformat(),
            "last_seen": finding.last_seen.isoformat(),
        },
        "asset": (
            {"id": asset.id, "asset_type": asset.asset_type, "value": asset.value}
            if asset is not None
            else None
        ),
        "evidence": (
            {
                "id": evidence.id,
                "evidence_tier": evidence.evidence_tier,
                "redaction_status": evidence.redaction_status,
                "mime_type": evidence.mime_type,
                "size_bytes": evidence.size_bytes,
                "sha256": evidence.sha256,
            }
            if evidence is not None
            else None
        ),
        "comments": [
            {
                "id": c.id,
                "author": c.author,
                "body": c.body,
                "created_at": c.created_at.isoformat(),
            }
            for c in comments
        ],
        "source_occurrences": [
            {
                "id": s.id,
                "scan_job_id": s.scan_job_id,
                "adapter_id": s.adapter_id,
                "source_rule_id": s.source_rule_id,
                "observed_at": s.observed_at.isoformat(),
                "redacted_payload": s.redacted_payload_json,
            }
            for s in sources
        ],
        "related_findings": [
            {
                "id": rf.id,
                "title": rf.title,
                "severity": rf.severity,
                "status": rf.status,
                "category": rf.category,
                "endpoint_or_location": rf.endpoint_or_location,
            }
            for rf in related
        ],
        "audit_history": [
            {
                "id": ev.id,
                "action": ev.action,
                "actor": ev.actor,
                "details": ev.details_json,
                "created_at": ev.created_at.isoformat(),
            }
            for ev in audit
        ],
    }


def import_sarif_findings(
    db: Session,
    *,
    project_id: str,
    asset_value: str,
    sarif_payload: dict[str, Any],
) -> dict[str, Any]:
    """Import untrusted SARIF 2.1.0 JSON safely with redaction and deduplication."""
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    if project.is_archived:
        raise ValueError("Cannot import findings into an archived project.")

    parsed_findings = parse_sarif_payload(sarif_payload)
    safe_asset_val = redact_text(asset_value.strip())
    asset_type = "repository" if safe_asset_val.startswith("repo://") else "file"
    canonical = canonicalize_asset_key(asset_type, safe_asset_val)
    asset = db.scalar(
        select(AssetORM).where(AssetORM.project_id == project_id, AssetORM.canonical_key == canonical)
    )
    now = datetime.now(timezone.utc)
    if asset is None:
        asset = AssetORM(
            project_id=project_id,
            asset_type=asset_type,
            value=safe_asset_val,
            canonical_key=canonical,
            discovery_source="sarif_import",
            first_seen=now,
            last_seen=now,
        )
        db.add(asset)
        db.flush()
    else:
        asset.last_seen = now

    created = 0
    deduplicated = 0
    for raw_f in parsed_findings:
        fp = compute_finding_fingerprint(
            project_id=project_id,
            adapter_id="sarif_import",
            source_rule_id=raw_f.source_rule_id,
            asset_canonical_key=canonical,
            endpoint_or_location=raw_f.endpoint_or_location,
        )
        existing = db.scalar(
            select(FindingORM).where(FindingORM.project_id == project_id, FindingORM.fingerprint == fp)
        )
        if existing is None:
            db.add(
                FindingORM(
                    project_id=project_id,
                    asset_id=asset.id,
                    fingerprint=fp,
                    source_tool="sarif_import",
                    source_rule_id=raw_f.source_rule_id,
                    title=raw_f.title,
                    description=raw_f.description,
                    endpoint_or_location=raw_f.endpoint_or_location,
                    source_severity=raw_f.source_severity,
                    severity=raw_f.source_severity,
                    category="SARIF Import",
                    priority=raw_f.priority,
                    confidence=raw_f.confidence,
                    proof_status=raw_f.proof_status,
                    status="Open",
                    remediation=raw_f.remediation,
                    evidence_snippet=raw_f.evidence_snippet,
                    is_mock=True,
                    occurrence_count=1,
                    first_seen=now,
                    last_seen=now,
                )
            )
            created += 1
        else:
            existing.occurrence_count += 1
            existing.evidence_snippet = raw_f.evidence_snippet
            existing.last_seen = now
            deduplicated += 1

    _audit(
        db,
        action="findings.sarif_imported",
        resource_type="project",
        resource_id=project_id,
        project_id=project_id,
        details={"created": created, "deduplicated": deduplicated, "total_parsed": len(parsed_findings)},
    )
    db.commit()
    return {"created": created, "deduplicated": deduplicated, "total_parsed": len(parsed_findings)}


# --- Reports ---

def create_report(db: Session, *, project_id: str, scan_job_id: str | None, title: str, fmt: str = "json") -> ReportORM:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")

    scopes = db.scalars(select(ScopeORM).where(ScopeORM.project_id == project_id)).all()
    assets = db.scalars(select(AssetORM).where(AssetORM.project_id == project_id)).all()

    q = select(FindingORM).where(FindingORM.project_id == project_id)
    if scan_job_id:
        q = q.where(FindingORM.latest_scan_job_id == scan_job_id)
    findings = db.scalars(q).all()

    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_status[f.status] = by_status.get(f.status, 0) + 1
        by_category[f.category] = by_category.get(f.category, 0) + 1

    summary = {
        "project_id": project_id,
        "project_name": project.name,
        "scan_job_id": scan_job_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "severity_counts": by_severity,
        "status_counts": by_status,
        "category_counts": by_category,
        "is_mock_data": True,
        "tool_version": "mock-2.0.0",
        "isolation_disclosure": (
            "Stage 2 mock-first platform — mock adapter only. No real scanner binaries executed. "
            "Windows Job Objects provide resource containment, not security isolation."
        ),
        "evidence_policy": "Redacted-only default (Tier 1 redacted original-format + Tier 2 normalized findings).",
    }

    content = {
        "summary": summary,
        "project": {
            "id": project.id,
            "name": project.name,
            "description": project.description,
        },
        "scopes": [
            {
                "id": s.id,
                "name": s.name,
                "allowed_targets": s.allowed_targets,
                "excluded_targets": s.excluded_targets,
                "allow_private_local_lab": s.allow_private_local_lab,
            }
            for s in scopes
        ],
        "assets": [
            {
                "id": a.id,
                "asset_type": a.asset_type,
                "value": a.value,
                "discovery_source": a.discovery_source,
            }
            for a in assets
        ],
        "findings": [
            {
                "id": f.id,
                "source_tool": f.source_tool,
                "source_rule_id": f.source_rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "category": f.category,
                "priority": f.priority,
                "status": f.status,
                "endpoint_or_location": f.endpoint_or_location,
                "remediation": f.remediation,
                "evidence_snippet": f.evidence_snippet,
                "triage_notes": f.triage_notes,
                "occurrence_count": f.occurrence_count,
                "is_mock": f.is_mock,
            }
            for f in findings
        ],
    }

    report = ReportORM(
        project_id=project_id,
        scan_job_id=scan_job_id,
        format=fmt,
        title=redact_text(title.strip()),
        summary_json=redact_value(summary),
        content_json=redact_value(content),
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


# --- Dashboard ---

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

    cat_rows = db.execute(
        select(FindingORM.category, func.count(FindingORM.id)).group_by(FindingORM.category)
    ).all()
    category_distribution = {cat: count for cat, count in cat_rows}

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
        "category_distribution": category_distribution,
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
