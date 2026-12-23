"""Safe background job supervisor for Stage 1 (mock adapters ONLY).

Enforces:
- Hard block against non-mock adapters in Stage 1 (`allow_real_scanners=False`).
- Per-job concurrency limit, timeout, and responsive cancellation.
- Controlled per-job temporary workspace creation, immediate cleanup, and
  startup crash-recovery purge.
- Pre-persistence recursive redaction before saving Tier 1 artifacts & Tier 2 findings.
- Recovery of interrupted `Running` jobs on restart.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentinel.domain.enums import JobStatus
from sentinel.domain.fingerprints import canonicalize_asset_key, compute_finding_fingerprint
from sentinel.infrastructure.artifacts import ArtifactStore
from sentinel.infrastructure.orm import (
    AssetORM,
    AuditEventORM,
    EvidenceArtifactORM,
    FindingORM,
    ScannerAdapterORM,
    ScanJobORM,
    SourceFindingORM,
)
from sentinel.observability.logging import get_logger
from sentinel.security.redaction import redact_exception_message, redact_text, redact_value
from sentinel.workers.mock_adapter import MockScannerAdapter
from sentinel.workers.protocol import JobExecutionRequest, ScannerAdapter

logger = get_logger("workers.supervisor")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class WorkerSupervisor:
    """Coordinates registered mock adapters and persists redacted results safely."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        artifact_store: ArtifactStore,
        max_concurrent_jobs: int = 2,
        default_timeout_seconds: int = 60,
        max_output_bytes: int = 2_097_152,
    ) -> None:
        self.session_factory = session_factory
        self.artifact_store = artifact_store
        self.max_concurrent_jobs = max_concurrent_jobs
        self.default_timeout_seconds = default_timeout_seconds
        self.max_output_bytes = max_output_bytes

        self._adapters: dict[str, ScannerAdapter] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._lock = threading.Lock()
        self._semaphore = threading.Semaphore(max_concurrent_jobs)

        # Register ONLY the controlled mock adapter in Stage 1
        self.register_adapter(MockScannerAdapter())

    def register_adapter(self, adapter: ScannerAdapter) -> None:
        if not adapter.metadata.is_mock:
            raise PermissionError(
                f"Real scanner adapter {adapter.metadata.adapter_id!r} is forbidden in Stage 1."
            )
        self._adapters[adapter.metadata.adapter_id] = adapter

    def list_adapters(self) -> list[ScannerAdapter]:
        return list(self._adapters.values())

    def get_adapter(self, adapter_id: str) -> ScannerAdapter:
        adapter = self._adapters.get(adapter_id)
        if adapter is None:
            raise KeyError(
                f"Adapter {adapter_id!r} is unavailable. Stage 1 enables mock adapters only."
            )
        return adapter

    def seed_adapters_in_db(self, db: Session) -> None:
        for adapter in self._adapters.values():
            meta = adapter.metadata
            existing = db.get(ScannerAdapterORM, meta.adapter_id)
            if existing is None:
                db.add(
                    ScannerAdapterORM(
                        adapter_id=meta.adapter_id,
                        adapter_version=meta.adapter_version,
                        tool_name=meta.tool_name,
                        tool_version=meta.tool_version,
                        is_mock=meta.is_mock,
                        enabled=True,
                        capabilities_json=meta.capabilities,
                        license_note=meta.license_note,
                    )
                )
        db.commit()

    def recover_on_startup(self) -> dict[str, int]:
        """Crash-recovery: purge orphaned temp workspaces and mark stale Running jobs Interrupted."""
        purged_dirs = self.artifact_store.purge_orphaned_temp_dirs()
        interrupted_jobs = 0
        with self.session_factory() as db:
            stale = db.scalars(
                select(ScanJobORM).where(ScanJobORM.status.in_([JobStatus.RUNNING.value]))
            ).all()
            for job in stale:
                job.status = JobStatus.INTERRUPTED.value
                job.error_message = "Job interrupted by prior backend shutdown/restart."
                job.finished_at = _utcnow()
                interrupted_jobs += 1
            if interrupted_jobs:
                db.add(
                    AuditEventORM(
                        actor="system",
                        action="jobs.recovered_on_startup",
                        resource_type="scan_job",
                        details_json={
                            "interrupted_jobs": interrupted_jobs,
                            "purged_temp_dirs": purged_dirs,
                        },
                    )
                )
            db.commit()
        return {"purged_temp_dirs": purged_dirs, "interrupted_jobs": interrupted_jobs}

    def submit_job(self, job_id: str, *, run_sync: bool = False) -> None:
        cancel_event = threading.Event()
        with self._lock:
            self._cancel_events[job_id] = cancel_event

        if run_sync:
            self._execute_job(job_id, cancel_event)
            return

        thread = threading.Thread(
            target=self._execute_job,
            args=(job_id, cancel_event),
            name=f"sentinel-job-{job_id[:8]}",
            daemon=True,
        )
        with self._lock:
            self._threads[job_id] = thread
        thread.start()

    def cancel_job(self, job_id: str) -> bool:
        with self._lock:
            event = self._cancel_events.get(job_id)
        if event is not None:
            event.set()
            return True
        # If queued and not started, mark cancelled directly
        with self.session_factory() as db:
            job = db.get(ScanJobORM, job_id)
            if job and job.status == JobStatus.QUEUED.value:
                job.status = JobStatus.CANCELLED.value
                job.finished_at = _utcnow()
                job.error_message = "Cancelled before execution."
                db.add(
                    AuditEventORM(
                        actor="local-owner",
                        action="scan_job.cancelled",
                        project_id=job.project_id,
                        resource_type="scan_job",
                        resource_id=job.id,
                        details_json={"previous_status": JobStatus.QUEUED.value},
                    )
                )
                db.commit()
                return True
        return False

    def _update_progress(self, job_id: str, progress: int) -> None:
        clamped = max(0, min(100, int(progress)))
        with self.session_factory() as db:
            job = db.get(ScanJobORM, job_id)
            if job and job.status == JobStatus.RUNNING.value:
                job.progress = clamped
                db.commit()

    def _execute_job(self, job_id: str, cancel_event: threading.Event) -> None:
        acquired = self._semaphore.acquire(timeout=self.default_timeout_seconds)
        if not acquired:
            self._mark_terminal(
                job_id,
                JobStatus.TIMED_OUT,
                error_message="Timed out waiting for worker concurrency slot.",
            )
            self._cleanup_tracking(job_id)
            return

        temp_created = False
        try:
            with self.session_factory() as db:
                job = db.get(ScanJobORM, job_id)
                if job is None:
                    return
                if cancel_event.is_set() or job.status == JobStatus.CANCELLED.value:
                    job.status = JobStatus.CANCELLED.value
                    job.finished_at = _utcnow()
                    db.commit()
                    return
                adapter = self.get_adapter(job.adapter_id)
                timeout_seconds = int(job.options_json.get("timeout_seconds", self.default_timeout_seconds))
                timeout_seconds = max(1, min(timeout_seconds, self.default_timeout_seconds))
                max_bytes = int(job.options_json.get("max_output_bytes", self.max_output_bytes))
                max_bytes = max(1024, min(max_bytes, self.max_output_bytes))

                job.status = JobStatus.RUNNING.value
                job.started_at = _utcnow()
                job.progress = 5
                db.commit()

                exec_req = JobExecutionRequest(
                    job_id=job.id,
                    project_id=job.project_id,
                    target=job.target,
                    options=dict(job.options_json),
                    max_output_bytes=max_bytes,
                    timeout_seconds=timeout_seconds,
                )

            # Create controlled per-job temp workspace (SRS-EVID-006)
            self.artifact_store.create_job_temp_dir(job_id)
            temp_created = True

            result_holder: dict[str, Any] = {}
            exc_holder: dict[str, BaseException] = {}

            def _runner() -> None:
                try:
                    result_holder["result"] = adapter.run(
                        exec_req,
                        cancel_event=cancel_event,
                        on_progress=lambda p: self._update_progress(job_id, p),
                    )
                except BaseException as exc:  # noqa: BLE001
                    exc_holder["exc"] = exc

            worker_thread = threading.Thread(target=_runner, daemon=True)
            worker_thread.start()
            worker_thread.join(timeout=timeout_seconds)

            if worker_thread.is_alive():
                cancel_event.set()
                worker_thread.join(timeout=1.0)
                self._mark_terminal(
                    job_id,
                    JobStatus.TIMED_OUT,
                    error_message=f"Job exceeded timeout of {timeout_seconds}s.",
                )
                return

            if "exc" in exc_holder:
                safe_err = redact_exception_message(exc_holder["exc"])
                logger.error("Worker execution error", extra={"structured": {"job_id": job_id, "error": safe_err}})
                self._mark_terminal(job_id, JobStatus.FAILED, exit_code=1, error_message=safe_err)
                return

            result = result_holder["result"]
            if cancel_event.is_set() or result.exit_code == 130:
                self._mark_terminal(
                    job_id,
                    JobStatus.CANCELLED,
                    exit_code=130,
                    error_message="Job cancelled by user.",
                )
                return

            # Pre-persistence redaction + resource-limit check (Tier 1 Redacted Original-Format)
            try:
                stored_artifact = self.artifact_store.save_redacted_json(
                    job_id=job_id,
                    payload=result.original_output,
                )
            except ValueError as limit_exc:
                self._mark_terminal(
                    job_id,
                    JobStatus.FAILED,
                    exit_code=2,
                    error_message=redact_exception_message(limit_exc),
                )
                return

            # Persist Tier 1 artifact metadata + Tier 2 Normalized Findings (deduplicated)
            with self.session_factory() as db:
                job = db.get(ScanJobORM, job_id)
                if job is None:
                    return

                evidence = EvidenceArtifactORM(
                    project_id=job.project_id,
                    scan_job_id=job.id,
                    evidence_tier=stored_artifact.evidence_tier,
                    redaction_status=stored_artifact.redaction_status,
                    mime_type=stored_artifact.mime_type,
                    relative_path=stored_artifact.relative_path,
                    size_bytes=stored_artifact.size_bytes,
                    sha256=stored_artifact.sha256,
                )
                db.add(evidence)
                db.flush()

                # Ensure asset exists for target
                asset_type = "repository" if job.target.startswith("repo://") else "url"
                canonical_key = canonicalize_asset_key(asset_type, job.target)
                asset = db.scalar(
                    select(AssetORM).where(
                        AssetORM.project_id == job.project_id,
                        AssetORM.canonical_key == canonical_key,
                    )
                )
                now = _utcnow()
                if asset is None:
                    asset = AssetORM(
                        project_id=job.project_id,
                        asset_type=asset_type,
                        value=job.target,
                        canonical_key=canonical_key,
                        discovery_source=job.adapter_id,
                        first_seen=now,
                        last_seen=now,
                    )
                    db.add(asset)
                    db.flush()
                else:
                    asset.last_seen = now

                created_findings = 0
                deduplicated_findings = 0
                for raw_f in result.findings:
                    fp = compute_finding_fingerprint(
                        project_id=job.project_id,
                        adapter_id=job.adapter_id,
                        source_rule_id=raw_f.source_rule_id,
                        asset_canonical_key=canonical_key,
                        endpoint_or_location=raw_f.endpoint_or_location,
                    )
                    existing_finding = db.scalar(
                        select(FindingORM).where(
                            FindingORM.project_id == job.project_id,
                            FindingORM.fingerprint == fp,
                        )
                    )
                    safe_title = redact_text(raw_f.title)
                    safe_desc = redact_text(raw_f.description)
                    safe_remed = redact_text(raw_f.remediation)
                    safe_snippet = redact_text(raw_f.evidence_snippet)
                    safe_raw = redact_value(raw_f.raw_fields)

                    if existing_finding is None:
                        finding = FindingORM(
                            project_id=job.project_id,
                            asset_id=asset.id,
                            latest_scan_job_id=job.id,
                            latest_evidence_id=evidence.id,
                            fingerprint=fp,
                            source_tool=job.adapter_id,
                            source_rule_id=raw_f.source_rule_id,
                            title=safe_title,
                            description=safe_desc,
                            endpoint_or_location=raw_f.endpoint_or_location,
                            source_severity=raw_f.source_severity,
                            severity=raw_f.source_severity,
                            confidence=raw_f.confidence,
                            proof_status=raw_f.proof_status,
                            status="Open",
                            remediation=safe_remed,
                            evidence_snippet=safe_snippet,
                            is_mock=True,
                            occurrence_count=1,
                            first_seen=now,
                            last_seen=now,
                        )
                        db.add(finding)
                        db.flush()
                        created_findings += 1
                    else:
                        finding = existing_finding
                        finding.latest_scan_job_id = job.id
                        finding.latest_evidence_id = evidence.id
                        finding.evidence_snippet = safe_snippet
                        finding.occurrence_count += 1
                        finding.last_seen = now
                        deduplicated_findings += 1

                    db.add(
                        SourceFindingORM(
                            finding_id=finding.id,
                            scan_job_id=job.id,
                            evidence_id=evidence.id,
                            adapter_id=job.adapter_id,
                            source_rule_id=raw_f.source_rule_id,
                            redacted_payload_json=safe_raw,
                            observed_at=now,
                        )
                    )

                job.exit_code = result.exit_code
                job.tool_version = result.tool_version
                job.rules_version = result.rules_version
                job.progress = 100
                job.finished_at = now
                if result.exit_code == 0:
                    job.status = JobStatus.SUCCEEDED.value
                    job.error_message = None
                else:
                    job.status = JobStatus.FAILED.value
                    job.error_message = redact_text(result.error_message or "Non-zero scanner exit code.")

                db.add(
                    AuditEventORM(
                        actor="worker-supervisor",
                        action=f"scan_job.{job.status.lower()}",
                        project_id=job.project_id,
                        resource_type="scan_job",
                        resource_id=job.id,
                        details_json={
                            "adapter_id": job.adapter_id,
                            "exit_code": result.exit_code,
                            "created_findings": created_findings,
                            "deduplicated_findings": deduplicated_findings,
                            "evidence_sha256": stored_artifact.sha256,
                            "is_mock": True,
                        },
                    )
                )
                db.commit()
        finally:
            if temp_created:
                try:
                    self.artifact_store.delete_job_temp_dir(job_id)
                except OSError as cleanup_exc:
                    logger.warning(
                        "Failed to delete job temp dir",
                        extra={"structured": {"job_id": job_id, "error": redact_exception_message(cleanup_exc)}},
                    )
            self._cleanup_tracking(job_id)
            self._semaphore.release()

    def _mark_terminal(
        self,
        job_id: str,
        status: JobStatus,
        *,
        exit_code: int | None = None,
        error_message: str | None = None,
    ) -> None:
        with self.session_factory() as db:
            job = db.get(ScanJobORM, job_id)
            if job is None:
                return
            job.status = status.value
            job.exit_code = exit_code
            job.error_message = redact_text(error_message) if error_message else None
            job.finished_at = _utcnow()
            db.add(
                AuditEventORM(
                    actor="worker-supervisor",
                    action=f"scan_job.{status.value.lower()}",
                    project_id=job.project_id,
                    resource_type="scan_job",
                    resource_id=job.id,
                    details_json={"exit_code": exit_code, "error": job.error_message},
                )
            )
            db.commit()

    def _cleanup_tracking(self, job_id: str) -> None:
        with self._lock:
            self._cancel_events.pop(job_id, None)
            self._threads.pop(job_id, None)
