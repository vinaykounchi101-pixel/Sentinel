"""Safe subprocess-based job supervisor for Stage 1 (mock adapters ONLY).

Enforces:
- Hard block against non-mock adapters in Stage 1 (`allow_real_scanners=False`).
- Separate supervised child process per job (`shell=False`, `close_fds=True`,
  minimal explicit environment, per-job `cwd`).
- Windows Job Object lifecycle/resource containment (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
  with fallback process-tree kill. NOTE: Job Objects are NOT a security sandbox.
- Bounded execution time, bounded stdout/stderr output size, and concurrency limits.
- Termination confirmation BEFORE marking a job terminal or deleting its temp workspace.
- Deterministic `shutdown()` cleanup so backend exit leaves no orphaned workers.
- Pre-persistence recursive redaction before saving Tier 1 artifacts & Tier 2 findings.
- Recovery of interrupted `Running` jobs on restart.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentinel.domain.enums import JobStatus
from sentinel.domain.fingerprints import canonicalize_asset_key, compute_finding_fingerprint
from sentinel.domain.risk_scoring import calculate_finding_risk
from sentinel.infrastructure.artifacts import ArtifactStore
from sentinel.infrastructure.orm import (
    AssetORM,
    AuditEventORM,
    EvidenceArtifactORM,
    FindingORM,
    FindingStatusHistoryORM,
    NotificationORM,
    ScannerAdapterORM,
    ScanJobORM,
    SourceFindingORM,
)
from sentinel.observability.logging import get_logger
from sentinel.security.redaction import redact_exception_message, redact_text, redact_value
from sentinel.workers.job_objects import (
    CREATE_SUSPENDED,
    WindowsJobObject,
    force_kill_process_tree,
    resume_main_thread,
)
from sentinel.workers.mock_adapter import MockScannerAdapter
from sentinel.workers.protocol import JobExecutionResult, RawAdapterFinding, ScannerAdapter

logger = get_logger("workers.supervisor")

_ALLOWED_ENV_KEYS = ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _build_minimal_worker_env(job_temp_dir: Path) -> dict[str, str]:
    """Construct minimal explicit environment for child worker (no secrets/proxies)."""
    env: dict[str, str] = {}
    for key in _ALLOWED_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    # Ensure sentinel package is importable inside the isolated child
    src_root = str(Path(__file__).resolve().parents[2])
    env["PYTHONPATH"] = src_root
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    # Direct temp dirs into the controlled per-job workspace
    env["TEMP"] = str(job_temp_dir)
    env["TMP"] = str(job_temp_dir)
    env["TMPDIR"] = str(job_temp_dir)
    return env


@dataclass
class _ActiveProcess:
    job_id: str
    proc: subprocess.Popen[bytes]
    job_object: WindowsJobObject | None
    cancel_file: Path
    cancel_event: threading.Event
    child_pids: list[int] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)


class WorkerSupervisor:
    """Coordinates registered mock adapters in supervised subprocesses."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        artifact_store: ArtifactStore,
        max_concurrent_jobs: int = 2,
        default_timeout_seconds: int = 60,
        max_output_bytes: int = 2_097_152,
        cancel_grace_seconds: float = 1.0,
    ) -> None:
        self.session_factory = session_factory
        self.artifact_store = artifact_store
        self.max_concurrent_jobs = max_concurrent_jobs
        self.default_timeout_seconds = default_timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.cancel_grace_seconds = cancel_grace_seconds

        self._adapters: dict[str, ScannerAdapter] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._active_procs: dict[str, _ActiveProcess] = {}
        self._lock = threading.Lock()
        self._semaphore = threading.Semaphore(max_concurrent_jobs)
        self._shutting_down = False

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

    def get_recorded_child_pids(self, job_id: str) -> list[int]:
        with self._lock:
            ap = self._active_procs.get(job_id)
            if ap is None:
                return []
            with ap.lock:
                return list(ap.child_pids)

    def submit_job(self, job_id: str, *, run_sync: bool = False) -> None:
        if self._shutting_down:
            raise RuntimeError("WorkerSupervisor is shutting down; new jobs rejected.")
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
            active = self._active_procs.get(job_id)
        if event is not None:
            event.set()
            if active is not None:
                try:
                    active.cancel_file.write_text("cancel", encoding="utf-8")
                except OSError:
                    pass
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

    def shutdown(self, timeout_seconds: float = 5.0) -> None:
        """Deterministically cancel and terminate all active worker process trees."""
        self._shutting_down = True
        with self._lock:
            job_ids = list(self._cancel_events.keys())
            actives = list(self._active_procs.values())
            threads = list(self._threads.values())

        for job_id in job_ids:
            self.cancel_job(job_id)

        for ap in actives:
            self._terminate_active_process(ap, force=True, wait_timeout=timeout_seconds)

        deadline = time.monotonic() + timeout_seconds
        for t in threads:
            remaining = max(0.1, deadline - time.monotonic())
            t.join(timeout=remaining)

    def _update_progress(self, job_id: str, progress: int) -> None:
        clamped = max(0, min(100, int(progress)))
        with self.session_factory() as db:
            job = db.get(ScanJobORM, job_id)
            if job and job.status == JobStatus.RUNNING.value:
                job.progress = clamped
                db.commit()

    def _terminate_active_process(
        self,
        ap: _ActiveProcess,
        *,
        force: bool = False,
        wait_timeout: float = 5.0,
    ) -> bool:
        """Terminate worker process tree and confirm exit. Returns True iff confirmed stopped."""
        proc = ap.proc
        if proc.poll() is not None:
            return True

        if not force:
            try:
                ap.cancel_file.write_text("cancel", encoding="utf-8")
            except OSError:
                pass
            try:
                proc.wait(timeout=self.cancel_grace_seconds)
                return True
            except subprocess.TimeoutExpired:
                pass

        # Force-terminate entire process tree
        if ap.job_object is not None and ap.job_object.active:
            ap.job_object.terminate(137)
        else:
            force_kill_process_tree(proc.pid)

        # Confirm termination via wait()
        try:
            proc.wait(timeout=wait_timeout)
        except subprocess.TimeoutExpired:
            force_kill_process_tree(proc.pid)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                return False

        return proc.poll() is not None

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
        termination_confirmed = True
        job_object: WindowsJobObject | None = None
        proc: subprocess.Popen[bytes] | None = None
        active_proc: _ActiveProcess | None = None

        try:
            with self.session_factory() as db:
                job = db.get(ScanJobORM, job_id)
                if job is None:
                    return
                if cancel_event.is_set() or self._shutting_down or job.status == JobStatus.CANCELLED.value:
                    job.status = JobStatus.CANCELLED.value
                    job.finished_at = _utcnow()
                    db.commit()
                    return
                adapter = self.get_adapter(job.adapter_id)
                if not adapter.metadata.is_mock:
                    raise PermissionError("Non-mock adapters are disabled in Stage 1.")
                timeout_seconds = int(job.options_json.get("timeout_seconds", self.default_timeout_seconds))
                timeout_seconds = max(1, min(timeout_seconds, self.default_timeout_seconds))
                max_bytes = int(job.options_json.get("max_output_bytes", self.max_output_bytes))
                max_bytes = max(1024, min(max_bytes, self.max_output_bytes))

                job.status = JobStatus.RUNNING.value
                job.started_at = _utcnow()
                job.progress = 5
                db.commit()

                request_payload = {
                    "job_id": job.id,
                    "project_id": job.project_id,
                    "adapter_id": job.adapter_id,
                    "target": job.target,
                    "options": dict(job.options_json),
                    "max_output_bytes": max_bytes,
                    "timeout_seconds": timeout_seconds,
                }

            # Create controlled per-job temp workspace (SRS-EVID-006)
            job_temp_dir = self.artifact_store.create_job_temp_dir(job_id)
            temp_created = True
            cancel_file = job_temp_dir / ".sentinel_cancel"
            request_payload["cancel_file"] = str(cancel_file)

            minimal_env = _build_minimal_worker_env(job_temp_dir)
            cmd = [sys.executable, "-m", "sentinel.workers.runner_process"]

            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.PIPE,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "shell": False,
                "close_fds": True,
                "cwd": str(job_temp_dir),
                "env": minimal_env,
            }
            if sys.platform == "win32":
                popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED
            else:
                popen_kwargs["start_new_session"] = True

            try:
                if sys.platform == "win32":
                    job_object = WindowsJobObject(active_process_limit=8)
                proc = subprocess.Popen(cmd, **popen_kwargs)
                if sys.platform == "win32":
                    assigned = job_object is not None and job_object.assign_process(proc)
                    if not assigned:
                        # Fail closed: kill the suspended process before any worker instruction executes
                        proc.kill()
                        proc.wait(timeout=5.0)
                        if job_object is not None:
                            job_object.close()
                            job_object = None
                        self._mark_terminal(
                            job_id,
                            JobStatus.FAILED,
                            exit_code=1,
                            error_message="Failed to assign suspended worker to Windows Job Object.",
                        )
                        return
                    if not resume_main_thread(proc.pid):
                        job_object.terminate(137)
                        proc.wait(timeout=5.0)
                        job_object.close()
                        job_object = None
                        self._mark_terminal(
                            job_id,
                            JobStatus.FAILED,
                            exit_code=1,
                            error_message="Failed to resume contained worker main thread.",
                        )
                        return
            except Exception as start_exc:
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    try:
                        proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        pass
                if job_object is not None:
                    job_object.close()
                    job_object = None
                safe_err = redact_exception_message(start_exc)
                self._mark_terminal(job_id, JobStatus.FAILED, exit_code=1, error_message=safe_err)
                return

            termination_confirmed = False
            active_proc = _ActiveProcess(
                job_id=job_id,
                proc=proc,
                job_object=job_object,
                cancel_file=cancel_file,
                cancel_event=cancel_event,
            )
            with self._lock:
                self._active_procs[job_id] = active_proc

            # Send request JSON on stdin and close immediately
            try:
                assert proc.stdin is not None
                proc.stdin.write(json.dumps(request_payload).encode("utf-8"))
                proc.stdin.close()
            except OSError:
                pass

            # Bounded incremental readers for stdout and stderr
            overflow_event = threading.Event()
            total_bytes_lock = threading.Lock()
            total_bytes = [0]
            stderr_chunks: list[bytes] = []
            result_holder: dict[str, Any] = {}
            parse_error: list[str] = []

            def _add_bytes(n: int) -> bool:
                with total_bytes_lock:
                    total_bytes[0] += n
                    if total_bytes[0] > max_bytes:
                        overflow_event.set()
                        return False
                return True

            def _read_stdout() -> None:
                assert proc is not None and proc.stdout is not None
                buf = bytearray()
                read_fn = getattr(proc.stdout, "read1", proc.stdout.read)
                while True:
                    chunk = read_fn(8192)
                    if not chunk:
                        break
                    if not _add_bytes(len(chunk)):
                        break
                    buf.extend(chunk)
                    while b"\n" in buf:
                        nl_idx = buf.index(b"\n")
                        line = bytes(buf[:nl_idx])
                        del buf[: nl_idx + 1]
                        if not line.strip():
                            continue
                        try:
                            event = json.loads(line.decode("utf-8", errors="replace"))
                        except json.JSONDecodeError as exc:
                            parse_error.append(f"Malformed worker output: {exc}")
                            continue
                        etype = event.get("type")
                        if etype == "progress":
                            self._update_progress(job_id, int(event.get("value", 0)))
                        elif etype == "child_pid":
                            pid_val = event.get("pid")
                            if isinstance(pid_val, int):
                                with active_proc.lock:
                                    active_proc.child_pids.append(pid_val)
                        elif etype == "result":
                            result_holder["payload"] = event.get("payload")

            def _read_stderr() -> None:
                assert proc is not None and proc.stderr is not None
                remaining = 65_536
                while remaining > 0:
                    chunk = proc.stderr.read(min(4096, remaining))
                    if not chunk:
                        break
                    stderr_chunks.append(chunk)
                    remaining -= len(chunk)

            t_out = threading.Thread(target=_read_stdout, daemon=True)
            t_err = threading.Thread(target=_read_stderr, daemon=True)
            t_out.start()
            t_err.start()

            # Supervise execution until exit, cancel, overflow, or timeout
            deadline = time.monotonic() + timeout_seconds
            reason: str | None = None
            while True:
                if proc.poll() is not None:
                    break
                if overflow_event.is_set():
                    reason = "overflow"
                    break
                if cancel_event.is_set() or self._shutting_down:
                    reason = "cancelled"
                    break
                if time.monotonic() >= deadline:
                    reason = "timeout"
                    break
                time.sleep(0.05)

            if reason is not None:
                force_kill = reason in {"overflow", "timeout"} or self._shutting_down
                termination_confirmed = self._terminate_active_process(
                    active_proc,
                    force=force_kill,
                    wait_timeout=5.0,
                )
            else:
                termination_confirmed = proc.poll() is not None

            # Close pipes and wait briefly for reader threads to drain
            t_out.join(timeout=1.5)
            t_err.join(timeout=1.5)
            if reason is None and overflow_event.is_set():
                reason = "overflow"
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

            if not termination_confirmed:
                logger.error(
                    "Worker termination could not be confirmed; retaining temp workspace",
                    extra={"structured": {"job_id": job_id, "pid": proc.pid, "reason": reason}},
                )
                self._mark_terminal(
                    job_id,
                    JobStatus.FAILED,
                    exit_code=None,
                    error_message="Worker termination could not be confirmed; manual review required.",
                )
                return

            if reason == "overflow":
                self._mark_terminal(
                    job_id,
                    JobStatus.FAILED,
                    exit_code=2,
                    error_message=f"Output size exceeds configured limit {max_bytes} bytes.",
                )
                return

            if reason == "timeout":
                self._mark_terminal(
                    job_id,
                    JobStatus.TIMED_OUT,
                    exit_code=proc.returncode,
                    error_message=f"Job exceeded timeout of {timeout_seconds}s (process tree terminated).",
                )
                return

            if reason == "cancelled":
                self._mark_terminal(
                    job_id,
                    JobStatus.CANCELLED,
                    exit_code=130,
                    error_message="Job cancelled by user (process tree terminated).",
                )
                return

            if proc.returncode != 0:
                stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
                safe_err = redact_text(stderr_text or f"Worker exited unexpectedly with code {proc.returncode}.")
                self._mark_terminal(
                    job_id,
                    JobStatus.FAILED,
                    exit_code=proc.returncode,
                    error_message=safe_err[:1000],
                )
                return

            if "payload" not in result_holder or not isinstance(result_holder["payload"], dict):
                err_detail = parse_error[0] if parse_error else "Worker exited without returning a result payload."
                self._mark_terminal(
                    job_id,
                    JobStatus.FAILED,
                    exit_code=1,
                    error_message=redact_text(err_detail),
                )
                return

            payload = result_holder["payload"]
            findings = [
                RawAdapterFinding(
                    source_rule_id=str(f["source_rule_id"]),
                    title=str(f["title"]),
                    description=str(f["description"]),
                    endpoint_or_location=str(f["endpoint_or_location"]),
                    source_severity=str(f["source_severity"]),
                    confidence=str(f["confidence"]),
                    proof_status=str(f["proof_status"]),
                    remediation=str(f["remediation"]),
                    evidence_snippet=str(f["evidence_snippet"]),
                    raw_fields=dict(f.get("raw_fields") or {}),
                    category=str(f.get("category") or "Web & API"),
                    priority=str(f.get("priority") or "P3"),
                )
                for f in payload.get("findings", [])
            ]
            result = JobExecutionResult(
                exit_code=int(payload.get("exit_code", 1)),
                tool_version=str(payload.get("tool_version", "mock-1.0.0")),
                rules_version=str(payload.get("rules_version", "synthetic-v1")),
                original_output=dict(payload.get("original_output") or {}),
                findings=findings,
                error_message=payload.get("error_message"),
            )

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

            self._persist_job_results(job_id, result, stored_artifact)
        except Exception as exc:  # noqa: BLE001
            safe_err = redact_exception_message(exc)
            logger.error("Worker supervision error", extra={"structured": {"job_id": job_id, "error": safe_err}})
            self._mark_terminal(job_id, JobStatus.FAILED, exit_code=1, error_message=safe_err)
        finally:
            # Close Job Object only after confirmed termination
            if job_object is not None:
                job_object.close()
            # Only clean up temporary workspace AFTER confirmed worker termination!
            if temp_created and termination_confirmed:
                try:
                    self.artifact_store.delete_job_temp_dir(job_id)
                except OSError as cleanup_exc:
                    logger.warning(
                        "Failed to delete job temp dir",
                        extra={"structured": {"job_id": job_id, "error": redact_exception_message(cleanup_exc)}},
                    )
            self._cleanup_tracking(job_id)
            self._semaphore.release()

    def _persist_job_results(self, job_id: str, result: JobExecutionResult, stored_artifact: Any) -> None:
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

            safe_target = redact_text(job.target)
            asset_type = "repository" if safe_target.startswith("repo://") else "url"
            canonical_key = canonicalize_asset_key(asset_type, safe_target)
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
                    value=safe_target,
                    canonical_key=canonical_key,
                    discovery_source=job.adapter_id,
                    first_seen=now,
                    last_seen=now,
                    last_assessed_at=now,
                )
                db.add(asset)
                db.flush()
            else:
                asset.last_seen = now
                asset.last_assessed_at = now

            created_findings = 0
            deduplicated_findings = 0
            for raw_f in result.findings:
                safe_endpoint = redact_text(raw_f.endpoint_or_location)
                fp = compute_finding_fingerprint(
                    project_id=job.project_id,
                    adapter_id=job.adapter_id,
                    source_rule_id=raw_f.source_rule_id,
                    asset_canonical_key=canonical_key,
                    endpoint_or_location=safe_endpoint,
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
                    expl = calculate_finding_risk(
                        severity=raw_f.source_severity,
                        confidence=raw_f.confidence,
                        status="Open",
                        occurrence_count=1,
                        asset_criticality=asset.criticality,
                        asset_exposure=asset.exposure,
                    )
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
                        endpoint_or_location=safe_endpoint,
                        source_severity=raw_f.source_severity,
                        severity=raw_f.source_severity,
                        category=redact_text(raw_f.category or "Web & API")[:64],
                        priority=raw_f.priority if raw_f.priority in {"P1", "P2", "P3", "P4"} else "P3",
                        confidence=raw_f.confidence,
                        proof_status=raw_f.proof_status,
                        status="Open",
                        risk_score=expl.score,
                        risk_band=expl.band,
                        scoring_version=expl.scoring_version,
                        remediation=safe_remed,
                        evidence_snippet=safe_snippet,
                        is_mock=True,
                        occurrence_count=1,
                        first_seen=now,
                        last_seen=now,
                    )
                    db.add(finding)
                    db.flush()
                    db.add(
                        FindingStatusHistoryORM(
                            finding_id=finding.id,
                            previous_status=None,
                            new_status="Open",
                            actor="worker-supervisor",
                            origin="automated",
                            reason=f"Discovered by {job.adapter_id} assessment.",
                            scan_job_id=job.id,
                        )
                    )
                    if finding.severity in {"High", "Critical"}:
                        dk = f"finding-high:{finding.id}:{job.id}"
                        if db.scalar(select(NotificationORM).where(NotificationORM.dedup_key == dk)) is None:
                            db.add(
                                NotificationORM(
                                    event_type="finding.new_high_critical",
                                    severity=finding.severity,
                                    title=f"New {finding.severity} finding: {safe_title[:120]}",
                                    body=f"Detected at {safe_endpoint}",
                                    project_id=job.project_id,
                                    finding_id=finding.id,
                                    scan_job_id=job.id,
                                    dedup_key=dk,
                                    is_read=False,
                                )
                            )
                    created_findings += 1
                else:
                    finding = existing_finding
                    finding.latest_scan_job_id = job.id
                    finding.latest_evidence_id = evidence.id
                    finding.evidence_snippet = safe_snippet
                    finding.occurrence_count += 1
                    # Detect reopened finding if a previously Fixed issue recurs
                    if finding.status == "Fixed":
                        prev = finding.status
                        finding.status = "Reopened"
                        db.add(
                            FindingStatusHistoryORM(
                                finding_id=finding.id,
                                previous_status=prev,
                                new_status="Reopened",
                                actor="worker-supervisor",
                                origin="automated",
                                reason=f"Rediscovered during assessment {job.id[:8]} (occurrence {finding.occurrence_count}).",
                                scan_job_id=job.id,
                            )
                        )
                        dk = f"finding-reopen:{finding.id}:{job.id}"
                        if db.scalar(select(NotificationORM).where(NotificationORM.dedup_key == dk)) is None:
                            db.add(
                                NotificationORM(
                                    event_type="finding.reopened",
                                    severity=finding.severity,
                                    title=f"Finding reopened: {finding.title[:120]}",
                                    body=f"Rediscovered at {finding.endpoint_or_location} (occurrence {finding.occurrence_count}).",
                                    project_id=job.project_id,
                                    finding_id=finding.id,
                                    scan_job_id=job.id,
                                    dedup_key=dk,
                                    is_read=False,
                                )
                            )
                    expl = calculate_finding_risk(
                        severity=finding.severity,
                        confidence=finding.confidence,
                        status=finding.status,
                        occurrence_count=finding.occurrence_count,
                        asset_criticality=asset.criticality,
                        asset_exposure=asset.exposure,
                        exploitability=finding.exploitability,
                    )
                    finding.risk_score = expl.score
                    finding.risk_band = expl.band
                    finding.scoring_version = expl.scoring_version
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
            self._active_procs.pop(job_id, None)
