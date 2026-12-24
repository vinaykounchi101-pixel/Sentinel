"""End-to-end API, worker lifecycle, dedup, temp cleanup, CLI parity, and dashboard tests."""

from __future__ import annotations

import json
import time
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from sentinel.infrastructure.orm import ScanJobORM
from sentinel_cli.cli import main as cli_main


def _setup_project_and_scope(client: TestClient, cli_headers: dict[str, str]) -> tuple[str, str]:
    p = client.post("/api/v1/projects", json={"name": "Demo Lab"}, headers=cli_headers)
    assert p.status_code == 201
    project_id = p.json()["id"]

    s = client.post(
        "/api/v1/scopes",
        json={
            "project_id": project_id,
            "name": "Localhost Test Scope",
            "allowed_targets": ["http://127.0.0.1:18080/"],
            "allow_private_local_lab": True,
            "authorization_basis": "Owner-controlled synthetic test fixture",
        },
        headers=cli_headers,
    )
    assert s.status_code == 201
    return project_id, s.json()["id"]


def test_real_scanner_execution_blocked(client: TestClient, cli_headers: dict[str, str]) -> None:
    project_id, scope_id = _setup_project_and_scope(client, cli_headers)
    for real_adapter in ("nuclei", "zap", "semgrep", "trivy", "nmap"):
        resp = client.post(
            "/api/v1/jobs",
            json={
                "project_id": project_id,
                "scope_id": scope_id,
                "adapter_id": real_adapter,
                "target": "http://127.0.0.1:18080/",
            },
            headers=cli_headers,
        )
        assert resp.status_code == 403


def _wait_for_job(client: TestClient, job_id: str, cli_headers: dict[str, str], timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    last = {}
    while time.monotonic() < deadline:
        resp = client.get(f"/api/v1/jobs/{job_id}", headers=cli_headers)
        assert resp.status_code == 200
        last = resp.json()
        if last["status"] in {"Succeeded", "Failed", "Cancelled", "TimedOut", "Interrupted"}:
            return last
        time.sleep(0.05)
    return last


def test_mock_scan_redaction_dedup_status_transitions_and_dashboard(
    client: TestClient, cli_headers: dict[str, str], app
) -> None:
    project_id, scope_id = _setup_project_and_scope(client, cli_headers)

    # First run (canary_secret) — creates findings & redacted Tier 1 artifact (async supervised worker)
    j1 = client.post(
        "/api/v1/jobs",
        json={
            "project_id": project_id,
            "scope_id": scope_id,
            "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "initiated_via": "web",
            "options": {"scenario": "canary_secret"},
        },
        headers=cli_headers,
    )
    assert j1.status_code == 201
    job1 = _wait_for_job(client, j1.json()["id"], cli_headers)
    assert job1["status"] == "Succeeded"
    assert job1["is_mock"] is True

    # Verify Tier 1 artifact has NO canary secrets on disk
    evidence_list = client.get(f"/api/v1/evidence?project_id={project_id}", headers=cli_headers).json()
    assert len(evidence_list) == 1
    assert evidence_list[0]["evidence_tier"] == "redacted_original"
    assert evidence_list[0]["redaction_status"] == "redacted"
    artifact_bytes = app.state.artifact_store.read_artifact(f"{job1['id']}.redacted.json")
    artifact_text = artifact_bytes.decode("utf-8")
    for canary in ("SENTINEL_CANARY_COOKIE_999", "SENTINEL_CANARY_BEARER_888", "sk-SENTINELCANARYKEY777666555"):
        assert canary not in artifact_text

    # Temp workspace must be deleted immediately after ingest
    assert not (app.state.settings.temp_workspace_root / job1["id"]).exists()

    # Second run (same target, standard scenario) — must deduplicate findings!
    j2 = client.post(
        "/api/v1/jobs",
        json={
            "project_id": project_id,
            "scope_id": scope_id,
            "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "initiated_via": "cli",
            "options": {"scenario": "standard"},
        },
        headers=cli_headers,
    )
    assert j2.status_code == 201
    job2 = _wait_for_job(client, j2.json()["id"], cli_headers)
    assert job2["status"] == "Succeeded"
    findings = client.get(f"/api/v1/findings?project_id={project_id}", headers=cli_headers).json()
    assert len(findings) == 3  # MOCK-HDR-001, MOCK-HDR-002, MOCK-SEC-999
    hdr1 = next(f for f in findings if f["source_rule_id"] == "MOCK-HDR-001")
    assert hdr1["occurrence_count"] == 2
    for f in findings:
        assert "SENTINEL_CANARY_COOKIE_999" not in json.dumps(f)

    # Finding status transitions including Reopened
    f_id = hdr1["id"]
    assert client.patch(f"/api/v1/findings/{f_id}/status", json={"status": "Fixed"}, headers=cli_headers).status_code == 200
    assert client.patch(f"/api/v1/findings/{f_id}/status", json={"status": "Reopened"}, headers=cli_headers).status_code == 200
    assert client.patch(f"/api/v1/findings/{f_id}/status", json={"status": "Open"}, headers=cli_headers).status_code == 400

    # Dashboard reflects real counts
    dash = client.get("/api/v1/dashboard", headers=cli_headers).json()
    assert dash["counts"]["projects"] == 1
    assert dash["counts"]["jobs"] == 2
    assert dash["counts"]["findings"] == 3
    assert dash["counts"]["evidence_artifacts"] == 2


def test_mock_scan_fail_oversized_and_cancel(client: TestClient, cli_headers: dict[str, str], app) -> None:
    project_id, scope_id = _setup_project_and_scope(client, cli_headers)

    # Fail scenario
    fail_resp = client.post(
        "/api/v1/jobs",
        json={
            "project_id": project_id, "scope_id": scope_id, "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "options": {"scenario": "fail"},
        },
        headers=cli_headers,
    ).json()
    fail_job = _wait_for_job(client, fail_resp["id"], cli_headers)
    assert fail_job["status"] == "Failed"
    assert fail_job["exit_code"] == 1

    # Oversized output resource limit scenario
    big_resp = client.post(
        "/api/v1/jobs",
        json={
            "project_id": project_id, "scope_id": scope_id, "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "options": {"scenario": "oversized"},
        },
        headers=cli_headers,
    ).json()
    big_job = _wait_for_job(client, big_resp["id"], cli_headers)
    assert big_job["status"] == "Failed"
    assert "exceeds configured limit" in (big_job["error_message"] or "")

    # Cancel slow running job
    slow = client.post(
        "/api/v1/jobs",
        json={
            "project_id": project_id, "scope_id": scope_id, "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "options": {"scenario": "slow", "duration_seconds": 10.0},
        },
        headers=cli_headers,
    ).json()
    time.sleep(0.35)
    cancel_resp = client.post(f"/api/v1/jobs/{slow['id']}/cancel", headers=cli_headers)
    assert cancel_resp.status_code == 200
    done = _wait_for_job(client, slow["id"], cli_headers)
    assert done["status"] == "Cancelled"

    # Health stays 200 OK after failures/cancels
    assert client.get("/health").status_code == 200


def test_startup_crash_recovery_purges_temp_and_marks_interrupted(client: TestClient, app) -> None:
    # Seed fake orphaned temp dir
    orphan = app.state.settings.temp_workspace_root / "orphan-job-999"
    orphan.mkdir(parents=True, exist_ok=True)
    (orphan / "unredacted.tmp").write_text("SECRET_LEFTOVER", encoding="utf-8")

    # Seed stale Running job
    with app.state.session_factory() as db:
        from sentinel.infrastructure.orm import ProjectORM, ScopeORM
        p = ProjectORM(name="CrashTest")
        db.add(p)
        db.flush()
        s = ScopeORM(project_id=p.id, name="S", allowed_targets=["http://127.0.0.1:18080/"], authorization_basis="test", allow_private_local_lab=True)
        db.add(s)
        db.flush()
        db.add(ScanJobORM(project_id=p.id, scope_id=s.id, adapter_id="mock", target="http://127.0.0.1:18080/", status="Running"))
        db.commit()

    recovery = app.state.supervisor.recover_on_startup()
    assert recovery["purged_temp_dirs"] >= 1
    assert recovery["interrupted_jobs"] == 1
    assert not orphan.exists()


def test_cli_version_and_help() -> None:
    runner = CliRunner()
    v = runner.invoke(cli_main, ["version"])
    assert v.exit_code == 0
    assert "sentinel 0.1.0-stage1" in v.output
    h = runner.invoke(cli_main, ["--help"])
    assert h.exit_code == 0
    assert "mock-scan" in h.output
    assert "findings" in h.output


def test_report_generation_includes_provenance_and_disclosure(client: TestClient, cli_headers: dict[str, str]) -> None:
    project_id, _ = _setup_project_and_scope(client, cli_headers)
    rep = client.post(
        "/api/v1/reports",
        json={"project_id": project_id, "title": "Stage 1 Summary", "format": "json"},
        headers=cli_headers,
    )
    assert rep.status_code == 201
    summary = rep.json()["summary_json"]
    assert summary["is_mock_data"] is True
    assert "not security isolation" in summary["isolation_disclosure"].lower()
    assert "redacted-only" in summary["evidence_policy"].lower()
