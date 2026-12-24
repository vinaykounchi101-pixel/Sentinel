"""Versioned REST API routes (/health, /ready, /api/v1/*)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from sentinel import __version__
from sentinel.api.deps import get_db, require_local_auth
from sentinel.api.schemas import (
    AssetCreate,
    AssetOut,
    AssetUpdate,
    ExchangeCodeRequest,
    FindingBulkStatusUpdate,
    FindingCommentCreate,
    FindingCommentOut,
    FindingOut,
    FindingStatusUpdate,
    FindingTriageUpdate,
    NotificationPreferencesUpdate,
    ProjectCreate,
    ProjectOut,
    ProjectUpdate,
    ReportCreate,
    ReportOut,
    SarifImportRequest,
    ScanJobCreate,
    ScanJobOut,
    ScheduleCreate,
    ScheduleOut,
    ScheduleUpdate,
    ScopeCreate,
    ScopeOut,
    ScopeUpdate,
    VerifyFixRequest,
)
from sentinel.application import analytics, operations, services
from sentinel.infrastructure.orm import (
    AssessmentScheduleORM,
    AssetORM,
    AuditEventORM,
    EvidenceArtifactORM,
    FindingORM,
    ProjectORM,
    ReportORM,
    ScannerAdapterORM,
    ScanJobORM,
    ScanProfileORM,
    ScheduleRunORM,
    ScopeORM,
)
from sentinel.infrastructure.reports import render_safe_html_report
from sentinel.security.redaction import redact_value
from sentinel.security.scope import ScopeViolationError
from sentinel.workers.adapters import get_stage3_adapters, probe_host_binary_presence
from sentinel.workers.job_objects import probe_job_object_support
from sentinel.workers.wsl_probe import probe_wsl2_environment

router = APIRouter()


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    return {
        "status": "ok",
        "version": __version__,
        "instance_id": settings.instance_id,
        "env": settings.env,
        "allow_real_scanners": settings.allow_real_scanners,
        "telemetry_enabled": settings.telemetry_enabled,
    }


@router.get("/ready")
def ready(db: Session = Depends(get_db)) -> dict[str, Any]:
    db.execute(text("SELECT 1"))
    return {"status": "ready", "database": "ok"}


# --- Local API Bootstrap (ADR-0003 B1) ---

@router.post("/api/v1/auth/local/issue-launch-code")
def issue_launch_code(
    request: Request,
    actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    """Mint a single-use B1 launch code. Restricted strictly to B2 local launcher/CLI bearer auth."""
    if actor != "cli-bearer":
        raise HTTPException(
            status_code=403,
            detail="Only the local B2 bearer-authenticated launcher may issue launch codes.",
        )
    auth_mgr = request.app.state.auth_manager
    code, _ = auth_mgr.issue_launch_code()
    return {
        "launch_code": code,
        "ttl_seconds": auth_mgr.launch_code_ttl_seconds,
        "note": "Deliver via URL fragment only; never log or persist in localStorage.",
    }


@router.post("/api/v1/auth/local/exchange")
def exchange_local_launch_code(
    payload: ExchangeCodeRequest,
    response: Response,
    request: Request,
) -> dict[str, Any]:
    auth_mgr = request.app.state.auth_manager
    result = auth_mgr.exchange_launch_code(payload.code)
    if result is None:
        raise HTTPException(status_code=401, detail="Invalid, expired, or already-used launch code.")
    session_id, csrf_nonce = result
    response.set_cookie(
        key=auth_mgr.cookie_name,
        value=session_id,
        httponly=True,
        samesite="strict",
        secure=False,
        path="/api/v1",
        max_age=auth_mgr.session_ttl_seconds,
    )
    return {
        "authenticated": True,
        "csrf_nonce": csrf_nonce,
        "instance_id": auth_mgr.instance_id,
        "cookie_name": auth_mgr.cookie_name,
        "note": "Keep csrf_nonce strictly in memory; never persist in localStorage.",
    }


@router.get("/api/v1/auth/local/session")
def get_local_session(request: Request) -> dict[str, Any]:
    auth_mgr = request.app.state.auth_manager
    cookie_val = request.cookies.get(auth_mgr.cookie_name)
    session = auth_mgr.verify_session(cookie_val)
    if session is None:
        raise HTTPException(status_code=401, detail="No active local session.")
    return {
        "authenticated": True,
        "csrf_nonce": session.csrf_nonce,
        "instance_id": session.instance_id,
        "cookie_name": auth_mgr.cookie_name,
    }


@router.post("/api/v1/auth/local/revoke")
def revoke_local_session(
    response: Response,
    request: Request,
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    auth_mgr = request.app.state.auth_manager
    cookie_val = request.cookies.get(auth_mgr.cookie_name)
    revoked = auth_mgr.revoke_session(cookie_val)
    response.delete_cookie(key=auth_mgr.cookie_name, path="/api/v1")
    return {"revoked": revoked}


# --- System & Dashboard ---

@router.get("/api/v1/system/status")
def system_status(
    request: Request,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    settings = request.app.state.settings
    auth_mgr = request.app.state.auth_manager
    containment = probe_job_object_support()
    db.execute(text("SELECT 1"))
    return {
        "version": __version__,
        "instance_id": settings.instance_id,
        "host": settings.host,
        "port": settings.port,
        "database_dialect": db.bind.dialect.name if db.bind else "unknown",
        "allow_real_scanners": settings.allow_real_scanners,
        "telemetry_enabled": settings.telemetry_enabled,
        "cli_auth_protection": auth_mgr.cli_protection_mode,
        "cli_protection_diagnostics": auth_mgr.protection_diagnostics(),
        "evidence_policy": "redacted_only_default",
        "containment": {
            "platform": containment.platform,
            "job_object_available": containment.job_object_available,
            "suspended_assign_supported": containment.suspended_assign_supported,
            "is_security_sandbox": containment.is_security_sandbox,
            "note": containment.note,
        },
        "limits": {
            "max_request_bytes": settings.max_request_bytes,
            "max_output_bytes": settings.max_output_bytes,
            "job_timeout_seconds": settings.job_timeout_seconds,
            "max_concurrent_jobs": settings.max_concurrent_jobs,
        },
    }


@router.get("/api/v1/dashboard")
def dashboard(
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    return services.get_dashboard_summary(db)


# --- Projects ---

@router.get("/api/v1/projects", response_model=list[ProjectOut])
def list_projects(
    include_archived: bool = True,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[ProjectORM]:
    q = select(ProjectORM)
    if not include_archived:
        q = q.where(ProjectORM.is_archived.is_(False))
    return list(db.scalars(q.order_by(ProjectORM.created_at.desc())).all())


@router.get("/api/v1/projects/{project_id}")
def get_project_overview(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        return services.get_project_overview(db, project_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/v1/projects", response_model=ProjectOut, status_code=201)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ProjectORM:
    return services.create_project(db, name=payload.name, description=payload.description)


@router.patch("/api/v1/projects/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: str,
    payload: ProjectUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ProjectORM:
    try:
        return services.update_project(
            db,
            project_id,
            name=payload.name,
            description=payload.description,
            is_archived=payload.is_archived,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/v1/projects/{project_id}/archive", response_model=ProjectOut)
def archive_project(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ProjectORM:
    try:
        return services.archive_project(db, project_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/api/v1/projects/{project_id}")
def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        services.delete_project(db, project_id)
        return {"deleted": True, "project_id": project_id}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# --- Scopes ---

@router.get("/api/v1/scopes", response_model=list[ScopeOut])
def list_scopes(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[ScopeORM]:
    q = select(ScopeORM)
    if project_id:
        q = q.where(ScopeORM.project_id == project_id)
    return list(db.scalars(q.order_by(ScopeORM.attested_at.desc())).all())


@router.post("/api/v1/scopes", response_model=ScopeOut, status_code=201)
def create_scope(
    payload: ScopeCreate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ScopeORM:
    try:
        return services.create_scope(
            db,
            project_id=payload.project_id,
            name=payload.name,
            allowed_targets=payload.allowed_targets,
            excluded_targets=payload.excluded_targets,
            allow_private_local_lab=payload.allow_private_local_lab,
            authorization_basis=payload.authorization_basis,
            attested_by=payload.attested_by,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.patch("/api/v1/scopes/{scope_id}", response_model=ScopeOut)
def update_scope(
    scope_id: str,
    payload: ScopeUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ScopeORM:
    try:
        return services.update_scope(
            db,
            scope_id,
            name=payload.name,
            allowed_targets=payload.allowed_targets,
            excluded_targets=payload.excluded_targets,
            allow_private_local_lab=payload.allow_private_local_lab,
            authorization_basis=payload.authorization_basis,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/api/v1/scopes/{scope_id}")
def delete_scope(
    scope_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        services.delete_scope(db, scope_id)
        return {"deleted": True, "scope_id": scope_id}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


# --- Assets ---

@router.get("/api/v1/assets", response_model=list[AssetOut])
def list_assets(
    project_id: str | None = None,
    asset_type: str | None = None,
    q: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[AssetORM]:
    stmt = select(AssetORM)
    if project_id:
        stmt = stmt.where(AssetORM.project_id == project_id)
    if asset_type:
        stmt = stmt.where(AssetORM.asset_type == asset_type)
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(AssetORM.value.ilike(like), AssetORM.discovery_source.ilike(like)))
    return list(db.scalars(stmt.order_by(AssetORM.last_seen.desc())).all())


@router.post("/api/v1/assets", response_model=AssetOut, status_code=201)
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> AssetORM:
    try:
        return services.create_asset(
            db,
            project_id=payload.project_id,
            asset_type=payload.asset_type,
            value=payload.value,
            discovery_source=payload.discovery_source,
            metadata=payload.metadata,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/api/v1/assets/{asset_id}", response_model=AssetOut)
def update_asset(
    asset_id: str,
    payload: AssetUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> AssetORM:
    try:
        return services.update_asset(
            db,
            asset_id,
            asset_type=payload.asset_type,
            value=payload.value,
            metadata=payload.metadata,
            criticality=payload.criticality,
            exposure=payload.exposure,
            tags=payload.tags,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.delete("/api/v1/assets/{asset_id}")
def delete_asset(
    asset_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        services.delete_asset(db, asset_id)
        return {"deleted": True, "asset_id": asset_id}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# --- Adapters & Profiles ---

@router.get("/api/v1/security/gates")
def list_security_gates(
    request: Request,
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    """Return formal Stage 3 mandatory security gates and live WSL2 capability probe."""
    settings = request.app.state.settings
    registry = request.app.state.gate_registry
    can_run, block_reasons = registry.can_execute_real_scanner(
        allow_real_scanners_setting=settings.allow_real_scanners,
        adapter_is_mock=False,
    )
    wsl = probe_wsl2_environment()
    return {
        "allow_real_scanners": settings.allow_real_scanners,
        "can_execute_real_scanners": can_run,
        "blocking_reasons": block_reasons,
        "gates": registry.snapshot(),
        "wsl2": wsl.to_dict(),
    }


@router.get("/api/v1/scanners/capabilities")
def scanner_capabilities(
    request: Request,
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    """Inspect mock + gated Stage 3 scanner adapters and unavailability reasons."""
    settings = request.app.state.settings
    registry = request.app.state.gate_registry
    can_real, block_reasons = registry.can_execute_real_scanner(
        allow_real_scanners_setting=settings.allow_real_scanners,
        adapter_is_mock=False,
    )
    host_bins = probe_host_binary_presence()
    items: list[dict[str, Any]] = [
        {
            "adapter_id": "mock",
            "tool_name": "Sentinel Mock Scanner (Synthetic)",
            "adapter_version": "2.0.0",
            "is_mock": True,
            "execution_mode": "mock",
            "available": True,
            "capabilities": ["mock_web", "mock_api", "mock_code", "mock_dependency", "mock_sarif"],
            "unavailable_reasons": [],
        }
    ]
    for adapter in get_stage3_adapters():
        meta = adapter.metadata
        bin_info = host_bins.get(meta.adapter_id, {})
        reasons = list(block_reasons)
        if not can_real:
            reasons.append(bin_info.get("note", "WSL2 worker verification pending."))
        items.append(
            {
                "adapter_id": meta.adapter_id,
                "tool_name": meta.tool_name,
                "adapter_version": meta.adapter_version,
                "tool_version": meta.tool_version,
                "is_mock": False,
                "execution_mode": "real",
                "available": can_real,
                "capabilities": meta.capabilities,
                "license_note": meta.license_note,
                "host_binary_presence": bin_info,
                "unavailable_reasons": [] if can_real else reasons,
            }
        )
    return {
        "allow_real_scanners": settings.allow_real_scanners,
        "can_execute_real_scanners": can_real,
        "scanners": items,
    }


@router.get("/api/v1/adapters")
def list_adapters(
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    rows = db.scalars(select(ScannerAdapterORM)).all()
    return [
        {
            "adapter_id": r.adapter_id,
            "adapter_version": r.adapter_version,
            "tool_name": r.tool_name,
            "tool_version": r.tool_version,
            "is_mock": r.is_mock,
            "enabled": r.enabled,
            "capabilities": r.capabilities_json,
            "license_note": r.license_note,
        }
        for r in rows
    ]


@router.get("/api/v1/profiles")
def list_profiles(
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    rows = db.scalars(select(ScanProfileORM)).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "adapter_id": r.adapter_id,
            "mode": r.mode,
            "description": r.description,
            "options": r.options_json,
            "is_mock": r.is_mock,
        }
        for r in rows
    ]


# --- Scan Jobs ---

@router.get("/api/v1/jobs", response_model=list[ScanJobOut])
def list_jobs(
    project_id: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[ScanJobORM]:
    q = select(ScanJobORM)
    if project_id:
        q = q.where(ScanJobORM.project_id == project_id)
    if status:
        q = q.where(ScanJobORM.status == status)
    return list(db.scalars(q.order_by(ScanJobORM.created_at.desc())).all())


@router.get("/api/v1/jobs/{job_id}", response_model=ScanJobOut)
def get_job(
    job_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ScanJobORM:
    job = db.get(ScanJobORM, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    return job


@router.post("/api/v1/jobs", response_model=ScanJobOut, status_code=201)
def create_job(
    payload: ScanJobCreate,
    request: Request,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ScanJobORM:
    try:
        job = services.prepare_scan_job(
            db,
            project_id=payload.project_id,
            scope_id=payload.scope_id,
            adapter_id=payload.adapter_id,
            target=payload.target,
            profile_id=payload.profile_id,
            options=payload.options,
            initiated_via=payload.initiated_via,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ScopeViolationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    request.app.state.supervisor.submit_job(job.id, run_sync=False)
    db.refresh(job)
    return job


@router.post("/api/v1/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    request: Request,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    job = db.get(ScanJobORM, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    cancelled = request.app.state.supervisor.cancel_job(job_id)
    return {"job_id": job_id, "cancel_requested": cancelled}


# --- Findings & Evidence ---

_SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}


@router.get("/api/v1/findings", response_model=list[FindingOut])
def list_findings(
    project_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    category: str | None = None,
    priority: str | None = None,
    q: str | None = None,
    sort: str = "last_seen",
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[FindingORM]:
    stmt = select(FindingORM)
    if project_id:
        stmt = stmt.where(FindingORM.project_id == project_id)
    if severity:
        stmt = stmt.where(FindingORM.severity == severity)
    if status:
        stmt = stmt.where(FindingORM.status == status)
    if category:
        stmt = stmt.where(FindingORM.category == category)
    if priority:
        stmt = stmt.where(FindingORM.priority == priority)
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                FindingORM.title.ilike(like),
                FindingORM.description.ilike(like),
                FindingORM.source_rule_id.ilike(like),
                FindingORM.endpoint_or_location.ilike(like),
            )
        )
    if sort == "occurrence_count":
        rows = list(db.scalars(stmt.order_by(FindingORM.occurrence_count.desc(), FindingORM.last_seen.desc())).all())
    elif sort == "first_seen":
        rows = list(db.scalars(stmt.order_by(FindingORM.first_seen.desc())).all())
    elif sort == "severity":
        rows = list(db.scalars(stmt.order_by(FindingORM.last_seen.desc())).all())
        rows.sort(key=lambda r: _SEVERITY_RANK.get(r.severity, 99))
    else:
        rows = list(db.scalars(stmt.order_by(FindingORM.last_seen.desc())).all())
    return rows


@router.get("/api/v1/findings/{finding_id}")
def get_finding_detail(
    finding_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        return services.get_finding_detail(db, finding_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/api/v1/findings/{finding_id}", response_model=FindingOut)
def triage_finding(
    finding_id: str,
    payload: FindingTriageUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> FindingORM:
    try:
        return services.update_finding_triage(
            db,
            finding_id,
            status=payload.status,
            severity=payload.severity,
            priority=payload.priority,
            triage_notes=payload.triage_notes,
            tags=payload.tags,
            assigned_to=payload.assigned_to,
            exploitability=payload.exploitability,
            remediation_due_at=payload.remediation_due_at,
            remediation_status=payload.remediation_status,
            remediation_verified=payload.remediation_verified,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Stage 4 Analytics & Intelligence ---

@router.get("/api/v1/analytics/posture")
def analytics_posture(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    return analytics.get_posture_dashboard(db, project_id=project_id)


@router.get("/api/v1/analytics/projects/{project_id}")
def analytics_project_risk(
    project_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        return analytics.get_project_intelligence(db, project_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/api/v1/analytics/assets")
def analytics_asset_risk(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    return analytics.get_asset_intelligence(db, project_id=project_id)


@router.get("/api/v1/analytics/recurring")
def analytics_recurring(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    return analytics.get_recurring_findings(db, project_id=project_id)


@router.get("/api/v1/analytics/compare")
def analytics_compare_jobs(
    base_job_id: str,
    target_job_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        return analytics.compare_assessments(db, base_job_id=base_job_id, target_job_id=target_job_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/v1/analytics/remediation")
def analytics_remediation(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    return analytics.get_remediation_intelligence(db, project_id=project_id)


@router.get("/api/v1/findings/{finding_id}/risk")
def finding_risk_explanation(
    finding_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        return analytics.get_finding_risk_explanation(db, finding_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# --- Stage 5 Operations: History, Verification, Notifications, Schedules, Monitoring ---

@router.get("/api/v1/findings/{finding_id}/history")
def finding_status_history(
    finding_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    try:
        return operations.get_finding_history(db, finding_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/v1/findings/{finding_id}/verify", response_model=FindingOut)
def verify_finding(
    finding_id: str,
    payload: VerifyFixRequest,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> FindingORM:
    try:
        return operations.verify_finding_fix(db, finding_id=finding_id, note=payload.note)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/v1/notifications")
def list_notifications_route(
    unread_only: bool = False,
    severity: str | None = None,
    event_type: str | None = None,
    limit: int = 50,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    rows = operations.list_notifications(
        db, unread_only=unread_only, severity=severity, event_type=event_type, limit=limit
    )
    return [
        {
            "id": n.id,
            "event_type": n.event_type,
            "severity": n.severity,
            "title": n.title,
            "body": n.body,
            "project_id": n.project_id,
            "finding_id": n.finding_id,
            "scan_job_id": n.scan_job_id,
            "is_read": n.is_read,
            "created_at": n.created_at.isoformat(),
        }
        for n in rows
    ]


@router.post("/api/v1/notifications/{notification_id}/read")
def mark_notification_read_route(
    notification_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        n = operations.mark_notification_read(db, notification_id)
        return {"id": n.id, "is_read": n.is_read}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/v1/notifications/read-all")
def mark_all_notifications_read_route(
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    count = operations.mark_all_notifications_read(db)
    return {"marked_read": count}


@router.get("/api/v1/notifications/preferences")
def get_notification_preferences_route(
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    pref = operations.get_or_create_preferences(db)
    return {
        "enabled_event_types": pref.enabled_event_types_json,
        "min_severity": pref.min_severity,
        "external_enabled": pref.external_enabled,
        "available_event_types": list(operations.ALL_EVENT_TYPES),
    }


@router.patch("/api/v1/notifications/preferences")
def update_notification_preferences_route(
    payload: NotificationPreferencesUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    pref = operations.update_preferences(
        db, enabled_event_types=payload.enabled_event_types, min_severity=payload.min_severity
    )
    return {
        "enabled_event_types": pref.enabled_event_types_json,
        "min_severity": pref.min_severity,
        "external_enabled": pref.external_enabled,
    }


@router.get("/api/v1/schedules", response_model=list[ScheduleOut])
def list_schedules_route(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[AssessmentScheduleORM]:
    q = select(AssessmentScheduleORM)
    if project_id:
        q = q.where(AssessmentScheduleORM.project_id == project_id)
    return list(db.scalars(q.order_by(AssessmentScheduleORM.created_at.desc())).all())


@router.post("/api/v1/schedules", response_model=ScheduleOut, status_code=201)
def create_schedule_route(
    payload: ScheduleCreate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> AssessmentScheduleORM:
    try:
        return operations.create_schedule(
            db,
            project_id=payload.project_id,
            scope_id=payload.scope_id,
            name=payload.name,
            target=payload.target,
            scenario=payload.scenario,
            frequency=payload.frequency,
            next_run_at=payload.next_run_at,
            adapter_id=payload.adapter_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.patch("/api/v1/schedules/{schedule_id}", response_model=ScheduleOut)
def update_schedule_route(
    schedule_id: str,
    payload: ScheduleUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> AssessmentScheduleORM:
    try:
        return operations.update_schedule(
            db,
            schedule_id,
            name=payload.name,
            enabled=payload.enabled,
            frequency=payload.frequency,
            scenario=payload.scenario,
            next_run_at=payload.next_run_at,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/api/v1/schedules/{schedule_id}")
def delete_schedule_route(
    schedule_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        operations.delete_schedule(db, schedule_id)
        return {"deleted": True, "schedule_id": schedule_id}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/api/v1/schedules/{schedule_id}/runs")
def list_schedule_runs_route(
    schedule_id: str,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ScheduleRunORM)
        .where(ScheduleRunORM.schedule_id == schedule_id)
        .order_by(ScheduleRunORM.started_at.desc())
        .limit(50)
    ).all()
    return [
        {
            "id": r.id,
            "schedule_id": r.schedule_id,
            "scan_job_id": r.scan_job_id,
            "status": r.status,
            "error_message": r.error_message,
            "scheduled_for": r.scheduled_for.isoformat() if r.scheduled_for else None,
            "started_at": r.started_at.isoformat(),
            "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        }
        for r in rows
    ]


@router.post("/api/v1/schedules/run-due")
def run_due_schedules_route(
    request: Request,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    executed = operations.run_due_schedules(db, request.app.state.supervisor)
    return {"executed_count": len(executed), "runs": executed}


@router.get("/api/v1/monitoring/overview")
def monitoring_overview_route(
    stale_days: int = 7,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    return operations.get_monitoring_overview(db, stale_days=stale_days)


@router.patch("/api/v1/findings/{finding_id}/status", response_model=FindingOut)
def update_finding_status(
    finding_id: str,
    payload: FindingStatusUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> FindingORM:
    try:
        return services.update_finding_status(db, finding_id, payload.status)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/v1/findings/bulk-status")
def bulk_update_finding_status(
    payload: FindingBulkStatusUpdate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    return services.bulk_update_finding_status(
        db,
        finding_ids=payload.finding_ids,
        new_status=payload.status,
    )


@router.post("/api/v1/findings/{finding_id}/comments", response_model=FindingCommentOut, status_code=201)
def add_finding_comment(
    finding_id: str,
    payload: FindingCommentCreate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> Any:
    try:
        return services.add_finding_comment(db, finding_id=finding_id, body=payload.body, author=payload.author)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/api/v1/findings/import-sarif", status_code=201)
def import_sarif(
    payload: SarifImportRequest,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    try:
        return services.import_sarif_findings(
            db,
            project_id=payload.project_id,
            asset_value=payload.asset_value,
            sarif_payload=payload.sarif,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/v1/evidence")
def list_evidence(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    q = select(EvidenceArtifactORM)
    if project_id:
        q = q.where(EvidenceArtifactORM.project_id == project_id)
    rows = db.scalars(q.order_by(EvidenceArtifactORM.created_at.desc())).all()
    return [
        {
            "id": r.id,
            "project_id": r.project_id,
            "scan_job_id": r.scan_job_id,
            "evidence_tier": r.evidence_tier,
            "redaction_status": r.redaction_status,
            "mime_type": r.mime_type,
            "size_bytes": r.size_bytes,
            "sha256": r.sha256,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/api/v1/evidence/{evidence_id}")
def get_evidence_detail(
    evidence_id: str,
    request: Request,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> dict[str, Any]:
    ev = db.get(EvidenceArtifactORM, evidence_id)
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence artifact not found.")
    excerpt: Any = None
    try:
        raw_bytes = request.app.state.artifact_store.read_artifact(ev.relative_path)
        parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        excerpt = redact_value(parsed)
    except Exception:
        excerpt = None
    return {
        "id": ev.id,
        "project_id": ev.project_id,
        "scan_job_id": ev.scan_job_id,
        "evidence_tier": ev.evidence_tier,
        "redaction_status": ev.redaction_status,
        "mime_type": ev.mime_type,
        "size_bytes": ev.size_bytes,
        "sha256": ev.sha256,
        "created_at": ev.created_at.isoformat(),
        "content": excerpt,
    }


# --- Reports & Audit ---

@router.get("/api/v1/reports", response_model=list[ReportOut])
def list_reports(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[ReportORM]:
    q = select(ReportORM)
    if project_id:
        q = q.where(ReportORM.project_id == project_id)
    return list(db.scalars(q.order_by(ReportORM.created_at.desc())).all())


@router.post("/api/v1/reports", response_model=ReportOut, status_code=201)
def create_report(
    payload: ReportCreate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ReportORM:
    try:
        return services.create_report(
            db,
            project_id=payload.project_id,
            scan_job_id=payload.scan_job_id,
            title=payload.title,
            fmt=payload.format,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/api/v1/reports/{report_id}/export")
def export_report(
    report_id: str,
    format: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> Response:
    report = db.get(ReportORM, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    fmt = (format or report.format or "json").lower()
    if fmt not in {"json", "html"}:
        raise HTTPException(status_code=400, detail="Unsupported report export format (use json or html).")

    content = redact_value(report.content_json or {"summary": report.summary_json})
    if fmt == "html":
        html_doc = render_safe_html_report(report.title, content)
        return Response(
            content=html_doc,
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="sentinel-report-{report.id[:8]}.html"',
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            },
        )

    export_payload = {
        "schema_version": "sentinel-report/v1",
        "report_id": report.id,
        "title": report.title,
        "format": "json",
        "created_at": report.created_at.isoformat(),
        **content,
    }
    return Response(
        content=json.dumps(export_payload, indent=2, default=str),
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="sentinel-report-{report.id[:8]}.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/api/v1/audit")
def list_audit_events(
    project_id: str | None = None,
    limit: int = 50,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    capped = max(1, min(limit, 200))
    q = select(AuditEventORM)
    if project_id:
        q = q.where(AuditEventORM.project_id == project_id)
    rows = db.scalars(q.order_by(AuditEventORM.created_at.desc()).limit(capped)).all()
    return [
        {
            "id": e.id,
            "actor": e.actor,
            "action": e.action,
            "project_id": e.project_id,
            "resource_type": e.resource_type,
            "resource_id": e.resource_id,
            "details": e.details_json,
            "created_at": e.created_at.isoformat(),
        }
        for e in rows
    ]
