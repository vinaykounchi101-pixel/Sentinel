"""Stage 5 security operations: durable lifecycle history, notifications, scheduler, monitoring.

All external notification providers and real scanner scheduling remain disabled by default.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.application import services
from sentinel.domain.risk_scoring import calculate_finding_risk
from sentinel.infrastructure.orm import (
    AssessmentScheduleORM,
    AssetORM,
    FindingORM,
    FindingStatusHistoryORM,
    NotificationORM,
    NotificationPreferenceORM,
    ProjectORM,
    ScanJobORM,
    ScheduleRunORM,
    ScopeORM,
)
from sentinel.security.redaction import redact_text

ALL_EVENT_TYPES: tuple[str, ...] = (
    "finding.new_high_critical",
    "finding.reopened",
    "remediation.overdue",
    "job.completed",
    "job.failed",
    "schedule.executed",
    "risk.posture_change",
)

_SEV_RANK = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


# --- External Notification Interface (Disabled by Default) ---

class NotificationDeliveryProvider(ABC):
    """Abstract provider for future external channels (email/Slack/webhook). Disabled by default."""

    @property
    @abstractmethod
    def provider_id(self) -> str: ...

    @property
    @abstractmethod
    def enabled(self) -> bool: ...

    @abstractmethod
    def deliver(self, notification: dict[str, Any]) -> bool: ...


# --- Durable Finding Lifecycle History ---

def record_status_transition(
    db: Session,
    *,
    finding_id: str,
    previous_status: str | None,
    new_status: str,
    actor: str = "local-owner",
    origin: str = "manual",
    reason: str = "",
    scan_job_id: str | None = None,
) -> FindingStatusHistoryORM:
    entry = FindingStatusHistoryORM(
        finding_id=finding_id,
        previous_status=previous_status,
        new_status=new_status,
        actor=redact_text(actor.strip() or "local-owner"),
        origin=origin if origin in {"manual", "automated"} else "manual",
        reason=redact_text(reason.strip()),
        scan_job_id=scan_job_id,
    )
    db.add(entry)
    return entry


def get_finding_history(db: Session, finding_id: str) -> list[dict[str, Any]]:
    finding = db.get(FindingORM, finding_id)
    if finding is None:
        raise LookupError("Finding not found.")
    rows = db.scalars(
        select(FindingStatusHistoryORM)
        .where(FindingStatusHistoryORM.finding_id == finding_id)
        .order_by(FindingStatusHistoryORM.created_at.asc())
    ).all()
    return [
        {
            "id": r.id,
            "finding_id": r.finding_id,
            "previous_status": r.previous_status,
            "new_status": r.new_status,
            "actor": r.actor,
            "origin": r.origin,
            "reason": r.reason,
            "scan_job_id": r.scan_job_id,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


def verify_finding_fix(
    db: Session,
    *,
    finding_id: str,
    note: str = "",
    actor: str = "local-owner",
) -> FindingORM:
    """Explicit verification step distinct from adding a remediation note."""
    finding = db.get(FindingORM, finding_id)
    if finding is None:
        raise LookupError("Finding not found.")
    if finding.status != "Fixed":
        raise ValueError("Only a finding in 'Fixed' status can be verified as remediated.")
    finding.remediation_verified = True
    finding.remediation_status = "Verified"
    if note.strip():
        finding.triage_notes = redact_text(note.strip())
    record_status_transition(
        db,
        finding_id=finding.id,
        previous_status=finding.status,
        new_status="Fixed",
        actor=actor,
        origin="manual",
        reason=f"Verification confirmed: {note.strip()}" if note.strip() else "Fix verification confirmed.",
    )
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
    db.commit()
    db.refresh(finding)
    return finding


# --- Internal Notifications & Preferences ---

def get_or_create_preferences(db: Session) -> NotificationPreferenceORM:
    pref = db.get(NotificationPreferenceORM, "default")
    if pref is None:
        pref = NotificationPreferenceORM(
            id="default",
            enabled_event_types_json=list(ALL_EVENT_TYPES),
            min_severity="Informational",
            external_enabled=False,
        )
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


def update_preferences(
    db: Session,
    *,
    enabled_event_types: list[str] | None = None,
    min_severity: str | None = None,
) -> NotificationPreferenceORM:
    pref = get_or_create_preferences(db)
    if enabled_event_types is not None:
        pref.enabled_event_types_json = [e for e in enabled_event_types if e in ALL_EVENT_TYPES]
    if min_severity is not None and min_severity in _SEV_RANK:
        pref.min_severity = min_severity
    # External delivery remains disabled in Stage 5 (zero outbound data transmission)
    pref.external_enabled = False
    pref.updated_at = _utcnow()
    db.commit()
    db.refresh(pref)
    return pref


def emit_notification(
    db: Session,
    *,
    event_type: str,
    severity: str,
    title: str,
    body: str,
    dedup_key: str,
    project_id: str | None = None,
    finding_id: str | None = None,
    scan_job_id: str | None = None,
) -> NotificationORM | None:
    """Create an internal notification respecting preferences & dedup_key uniqueness."""
    pref = get_or_create_preferences(db)
    if event_type not in (pref.enabled_event_types_json or list(ALL_EVENT_TYPES)):
        return None
    if _SEV_RANK.get(severity, 0) < _SEV_RANK.get(pref.min_severity, 0):
        return None
    existing = db.scalar(select(NotificationORM).where(NotificationORM.dedup_key == dedup_key))
    if existing is not None:
        return None
    notif = NotificationORM(
        event_type=event_type,
        severity=severity,
        title=redact_text(title)[:250],
        body=redact_text(body),
        project_id=project_id,
        finding_id=finding_id,
        scan_job_id=scan_job_id,
        dedup_key=dedup_key[:128],
        is_read=False,
    )
    db.add(notif)
    return notif


def list_notifications(
    db: Session,
    *,
    unread_only: bool = False,
    severity: str | None = None,
    event_type: str | None = None,
    limit: int = 50,
) -> list[NotificationORM]:
    q = select(NotificationORM)
    if unread_only:
        q = q.where(NotificationORM.is_read.is_(False))
    if severity:
        q = q.where(NotificationORM.severity == severity)
    if event_type:
        q = q.where(NotificationORM.event_type == event_type)
    return list(db.scalars(q.order_by(NotificationORM.created_at.desc()).limit(max(1, min(limit, 200)))).all())


def mark_notification_read(db: Session, notification_id: str) -> NotificationORM:
    notif = db.get(NotificationORM, notification_id)
    if notif is None:
        raise LookupError("Notification not found.")
    notif.is_read = True
    db.commit()
    db.refresh(notif)
    return notif


def mark_all_notifications_read(db: Session) -> int:
    rows = db.scalars(select(NotificationORM).where(NotificationORM.is_read.is_(False))).all()
    for r in rows:
        r.is_read = True
    db.commit()
    return len(rows)


# --- Mock-Only Assessment Scheduler ---

def _next_run_after(current: datetime, frequency: str) -> datetime | None:
    if frequency == "daily":
        return current + timedelta(days=1)
    if frequency == "weekly":
        return current + timedelta(days=7)
    return None  # "once" disables after execution


def create_schedule(
    db: Session,
    *,
    project_id: str,
    scope_id: str,
    name: str,
    target: str,
    scenario: str = "standard",
    frequency: str = "daily",
    next_run_at: datetime | None = None,
    adapter_id: str = "mock",
) -> AssessmentScheduleORM:
    if adapter_id != "mock":
        raise PermissionError("Scheduled execution supports 'mock' adapter only in Stage 5.")
    if frequency not in {"once", "daily", "weekly"}:
        raise ValueError("Frequency must be 'once', 'daily', or 'weekly'.")
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    scope = db.get(ScopeORM, scope_id)
    if scope is None or scope.project_id != project_id:
        raise LookupError("Scope not found for this project.")

    now = _utcnow()
    sched = AssessmentScheduleORM(
        project_id=project_id,
        scope_id=scope_id,
        name=redact_text(name.strip()),
        adapter_id="mock",
        target=redact_text(target.strip()),
        scenario=scenario,
        frequency=frequency,
        enabled=True,
        next_run_at=next_run_at or (now + timedelta(days=1 if frequency == "daily" else 7 if frequency == "weekly" else 0)),
        last_status="Never",
    )
    db.add(sched)
    db.commit()
    db.refresh(sched)
    return sched


def update_schedule(
    db: Session,
    schedule_id: str,
    *,
    name: str | None = None,
    enabled: bool | None = None,
    frequency: str | None = None,
    scenario: str | None = None,
    next_run_at: datetime | None = None,
) -> AssessmentScheduleORM:
    sched = db.get(AssessmentScheduleORM, schedule_id)
    if sched is None:
        raise LookupError("Schedule not found.")
    if name is not None:
        sched.name = redact_text(name.strip())
    if enabled is not None:
        sched.enabled = bool(enabled)
    if frequency is not None:
        if frequency not in {"once", "daily", "weekly"}:
            raise ValueError("Invalid frequency.")
        sched.frequency = frequency
    if scenario is not None:
        sched.scenario = scenario
    if next_run_at is not None:
        sched.next_run_at = next_run_at
    sched.updated_at = _utcnow()
    db.commit()
    db.refresh(sched)
    return sched


def delete_schedule(db: Session, schedule_id: str) -> None:
    sched = db.get(AssessmentScheduleORM, schedule_id)
    if sched is None:
        raise LookupError("Schedule not found.")
    db.delete(sched)
    db.commit()


def run_due_schedules(
    db: Session,
    supervisor: Any,
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Run all enabled schedules due at `now` (injectable clock for deterministic tests).

    Prevents duplicate executions for the same `scheduled_for` slot and handles
    missed schedules safely by advancing `next_run_at` relative to `now`.
    """
    current = _as_utc(now or _utcnow())
    due = db.scalars(
        select(AssessmentScheduleORM).where(
            AssessmentScheduleORM.enabled.is_(True),
            AssessmentScheduleORM.next_run_at.is_not(None),
        )
    ).all()
    executed: list[dict[str, Any]] = []

    for sched in due:
        if sched.next_run_at is None or _as_utc(sched.next_run_at) > current:
            continue
        scheduled_for = _as_utc(sched.next_run_at)

        # Duplicate-run guard: skip if this schedule slot was already executed
        already = db.scalar(
            select(ScheduleRunORM).where(
                ScheduleRunORM.schedule_id == sched.id,
                ScheduleRunORM.scheduled_for == scheduled_for,
            )
        )
        if already is not None:
            continue

        run = ScheduleRunORM(
            schedule_id=sched.id,
            status="Running",
            scheduled_for=scheduled_for,
            started_at=current,
        )
        db.add(run)
        db.flush()

        try:
            job = services.prepare_scan_job(
                db,
                project_id=sched.project_id,
                scope_id=sched.scope_id,
                adapter_id="mock",
                target=sched.target,
                options={"scenario": sched.scenario},
                initiated_via="scheduler",
            )
            run.scan_job_id = job.id
            run.status = "Queued"
            run.finished_at = current
            sched.last_run_at = current
            sched.last_job_id = job.id
            sched.last_status = "Queued"

            nxt = _next_run_after(current, sched.frequency)
            sched.next_run_at = nxt
            if sched.frequency == "once":
                sched.enabled = False

            emit_notification(
                db,
                event_type="schedule.executed",
                severity="Informational",
                title=f"Scheduled mock assessment queued: {sched.name}",
                body=f"Scenario '{sched.scenario}' queued against {sched.target}.",
                dedup_key=f"sched:{sched.id}:{scheduled_for.isoformat()}",
                project_id=sched.project_id,
                scan_job_id=job.id,
            )
            db.commit()
            supervisor.submit_job(job.id, run_sync=False)
            executed.append({"schedule_id": sched.id, "job_id": job.id, "status": "Queued"})
        except Exception as exc:
            run.status = "Failed"
            run.error_message = redact_text(str(exc))
            run.finished_at = current
            sched.last_status = "Failed"
            sched.last_run_at = current
            nxt = _next_run_after(current, sched.frequency)
            sched.next_run_at = nxt
            if sched.frequency == "once":
                sched.enabled = False
            emit_notification(
                db,
                event_type="job.failed",
                severity="High",
                title=f"Scheduled mock assessment failed: {sched.name}",
                body=redact_text(str(exc)),
                dedup_key=f"sched-fail:{sched.id}:{scheduled_for.isoformat()}",
                project_id=sched.project_id,
            )
            db.commit()
            executed.append({"schedule_id": sched.id, "job_id": None, "status": "Failed", "error": run.error_message})
    return executed


# --- Project & Asset Monitoring ---

def get_monitoring_overview(db: Session, *, stale_days: int = 7) -> dict[str, Any]:
    now = _utcnow()
    cutoff = now - timedelta(days=max(1, stale_days))
    projects = db.scalars(select(ProjectORM)).all()
    assets = db.scalars(select(AssetORM)).all()
    findings = db.scalars(select(FindingORM)).all()

    unassessed_assets = [a for a in assets if a.last_assessed_at is None]
    stale_assets = [
        a for a in assets if a.last_assessed_at is not None and _as_utc(a.last_assessed_at) < cutoff
    ]
    reopened_count = sum(1 for f in findings if f.status == "Reopened")
    accepted_risk_count = sum(1 for f in findings if f.status == "Accepted Risk")
    unread_notifications = len(
        db.scalars(select(NotificationORM).where(NotificationORM.is_read.is_(False))).all()
    )
    active_schedules = len(
        db.scalars(select(AssessmentScheduleORM).where(AssessmentScheduleORM.enabled.is_(True))).all()
    )

    return {
        "stale_threshold_days": stale_days,
        "total_projects": len(projects),
        "total_assets": len(assets),
        "unassessed_assets_count": len(unassessed_assets),
        "stale_assets_count": len(stale_assets),
        "reopened_findings_count": reopened_count,
        "accepted_risk_count": accepted_risk_count,
        "unread_notifications": unread_notifications,
        "active_schedules": active_schedules,
        "stale_assets": [
            {"id": a.id, "value": a.value, "project_id": a.project_id, "last_assessed_at": a.last_assessed_at.isoformat()}
            for a in stale_assets[:20]
        ],
        "unassessed_assets": [
            {"id": a.id, "value": a.value, "project_id": a.project_id}
            for a in unassessed_assets[:20]
        ],
        "note": "Unassessed assets are NOT considered secure. Scheduled execution uses mock scenarios only.",
    }
