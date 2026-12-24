"""Versioned REST API routes (/health, /ready, /api/v1/*)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from sentinel import __version__
from sentinel.api.deps import get_db, require_local_auth
from sentinel.api.schemas import (
    AssetCreate,
    AssetOut,
    ExchangeCodeRequest,
    FindingOut,
    FindingStatusUpdate,
    ProjectCreate,
    ProjectOut,
    ReportCreate,
    ReportOut,
    ScanJobCreate,
    ScanJobOut,
    ScopeCreate,
    ScopeOut,
)
from sentinel.application import services
from sentinel.infrastructure.orm import (
    AssetORM,
    AuditEventORM,
    EvidenceArtifactORM,
    FindingORM,
    ProjectORM,
    ReportORM,
    ScannerAdapterORM,
    ScanJobORM,
    ScanProfileORM,
    ScopeORM,
)
from sentinel.security.scope import ScopeViolationError
from sentinel.workers.job_objects import probe_job_object_support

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
        secure=False,  # loopback HTTP local profile; set True when behind TLS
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
    """Restore authenticated browser state after page reload using HttpOnly cookie (zero localStorage)."""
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
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[ProjectORM]:
    return list(db.scalars(select(ProjectORM).order_by(ProjectORM.created_at.desc())).all())


@router.post("/api/v1/projects", response_model=ProjectOut, status_code=201)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> ProjectORM:
    return services.create_project(db, name=payload.name, description=payload.description)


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


# --- Assets ---

@router.get("/api/v1/assets", response_model=list[AssetOut])
def list_assets(
    project_id: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[AssetORM]:
    q = select(AssetORM)
    if project_id:
        q = q.where(AssetORM.project_id == project_id)
    return list(db.scalars(q.order_by(AssetORM.last_seen.desc())).all())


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
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# --- Adapters & Profiles ---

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
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[ScanJobORM]:
    q = select(ScanJobORM)
    if project_id:
        q = q.where(ScanJobORM.project_id == project_id)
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

    # Never honor user-controlled synchronous worker execution in API paths.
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

@router.get("/api/v1/findings", response_model=list[FindingOut])
def list_findings(
    project_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[FindingORM]:
    q = select(FindingORM)
    if project_id:
        q = q.where(FindingORM.project_id == project_id)
    if severity:
        q = q.where(FindingORM.severity == severity)
    if status:
        q = q.where(FindingORM.status == status)
    return list(db.scalars(q.order_by(FindingORM.last_seen.desc())).all())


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


@router.get("/api/v1/audit")
def list_audit_events(
    limit: int = 50,
    db: Session = Depends(get_db),
    _actor: str = Depends(require_local_auth),
) -> list[dict[str, Any]]:
    capped = max(1, min(limit, 200))
    rows = db.scalars(select(AuditEventORM).order_by(AuditEventORM.created_at.desc()).limit(capped)).all()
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
