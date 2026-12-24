"""Stage 5 operations tests: Accepted Risk, durable history, verification, notifications, scheduler, monitoring."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from sentinel.application import operations
from sentinel.domain.risk_scoring import calculate_finding_risk
from sentinel_cli.cli import main as cli_main


def _wait_job(client: TestClient, job_id: str, cli_headers: dict[str, str], timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    last = {}
    while time.monotonic() < deadline:
        r = client.get(f"/api/v1/jobs/{job_id}", headers=cli_headers)
        assert r.status_code == 200
        last = r.json()
        if last["status"] in {"Succeeded", "Failed", "Cancelled", "TimedOut", "Interrupted"}:
            return last
        time.sleep(0.05)
    return last


def test_stage5_accepted_risk_preserves_technical_risk(client: TestClient, cli_headers: dict[str, str]) -> None:
    p = client.post("/api/v1/projects", json={"name": "Risk Accept Demo"}, headers=cli_headers)
    pid = p.json()["id"]
    sc = client.post(
        "/api/v1/scopes",
        json={
            "project_id": pid,
            "name": "Local",
            "allowed_targets": ["http://127.0.0.1:18080/"],
            "allow_private_local_lab": True,
            "authorization_basis": "Stage 5 test",
        },
        headers=cli_headers,
    )
    j = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid, "scope_id": sc.json()["id"], "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/", "options": {"scenario": "canary_secret"},
        },
        headers=cli_headers,
    )
    assert _wait_job(client, j.json()["id"], cli_headers)["status"] == "Succeeded"

    findings = client.get(f"/api/v1/findings?project_id={pid}", headers=cli_headers).json()
    high_f = next(f for f in findings if f["severity"] == "High")
    before_score = high_f["risk_score"]
    before_band = high_f["risk_band"]

    upd = client.patch(
        f"/api/v1/findings/{high_f['id']}",
        json={"status": "Accepted Risk", "triage_notes": "Business risk accepted for Q1."},
        headers=cli_headers,
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "Accepted Risk"
    assert upd.json()["risk_score"] == before_score
    assert upd.json()["risk_band"] == before_band

    expl = client.get(f"/api/v1/findings/{high_f['id']}/risk", headers=cli_headers).json()
    assert expl["risk_accepted"] is True
    assert expl["score"] == before_score
    assert expl["technical_score"] == before_score


def test_stage5_durable_history_verify_and_auto_reopen(client: TestClient, cli_headers: dict[str, str]) -> None:
    p = client.post("/api/v1/projects", json={"name": "History Demo"}, headers=cli_headers)
    pid = p.json()["id"]
    sc = client.post(
        "/api/v1/scopes",
        json={
            "project_id": pid,
            "name": "Local",
            "allowed_targets": ["http://127.0.0.1:18080/"],
            "allow_private_local_lab": True,
            "authorization_basis": "Stage 5 history test",
        },
        headers=cli_headers,
    )
    sid = sc.json()["id"]
    j1 = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid, "scope_id": sid, "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/", "options": {"scenario": "canary_secret"},
        },
        headers=cli_headers,
    )
    assert _wait_job(client, j1.json()["id"], cli_headers)["status"] == "Succeeded"

    f = client.get(f"/api/v1/findings?project_id={pid}", headers=cli_headers).json()[0]
    fid = f["id"]

    # Adding a note alone must NOT verify or fix
    assert client.post(f"/api/v1/findings/{fid}/verify", json={"note": "premature"}, headers=cli_headers).status_code == 400

    # Manual transition -> Fixed -> Verify
    assert client.patch(f"/api/v1/findings/{fid}", json={"status": "Fixed", "triage_notes": "Patched."}, headers=cli_headers).status_code == 200
    vf = client.post(f"/api/v1/findings/{fid}/verify", json={"note": "Confirmed fixed in staging."}, headers=cli_headers)
    assert vf.status_code == 200 and vf.json()["remediation_verified"] is True

    # Reassessment rediscovers finding -> automatic Reopened + notification!
    j2 = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid, "scope_id": sid, "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/", "options": {"scenario": "canary_secret"},
        },
        headers=cli_headers,
    )
    assert _wait_job(client, j2.json()["id"], cli_headers)["status"] == "Succeeded"

    hist = client.get(f"/api/v1/findings/{fid}/history", headers=cli_headers).json()
    assert len(hist) >= 4
    assert hist[0]["origin"] == "automated" and hist[0]["new_status"] == "Open"
    assert any(h["origin"] == "manual" and h["new_status"] == "Fixed" for h in hist)
    assert any(h["origin"] == "automated" and h["new_status"] == "Reopened" for h in hist)

    notifs = client.get("/api/v1/notifications", headers=cli_headers).json()
    assert any(n["event_type"] == "finding.reopened" for n in notifs)
    assert any(n["event_type"] == "finding.new_high_critical" for n in notifs)

    # Mark one read and mark all read
    nid = notifs[0]["id"]
    assert client.post(f"/api/v1/notifications/{nid}/read", headers=cli_headers).json()["is_read"] is True
    assert client.post("/api/v1/notifications/read-all", headers=cli_headers).status_code == 200
    assert client.get("/api/v1/notifications?unread_only=true", headers=cli_headers).json() == []


def test_stage5_scheduler_mock_only_dedup_and_missed_run(client: TestClient, cli_headers: dict[str, str], app) -> None:
    p = client.post("/api/v1/projects", json={"name": "Schedule Demo"}, headers=cli_headers)
    pid = p.json()["id"]
    sc = client.post(
        "/api/v1/scopes",
        json={
            "project_id": pid,
            "name": "Local",
            "allowed_targets": ["http://127.0.0.1:18080/"],
            "allow_private_local_lab": True,
            "authorization_basis": "Stage 5 schedule test",
        },
        headers=cli_headers,
    )
    sid = sc.json()["id"]

    # Non-mock adapter MUST be rejected
    bad = client.post(
        "/api/v1/schedules",
        json={
            "project_id": pid, "scope_id": sid, "name": "Bad",
            "target": "http://127.0.0.1:18080/", "adapter_id": "nuclei",
        },
        headers=cli_headers,
    )
    assert bad.status_code == 403

    # Past-due daily schedule -> run once with injectable clock -> advances to tomorrow
    past = datetime.now(timezone.utc) - timedelta(hours=3)
    created = client.post(
        "/api/v1/schedules",
        json={
            "project_id": pid, "scope_id": sid, "name": "Daily Mock",
            "target": "http://127.0.0.1:18080/", "scenario": "standard",
            "frequency": "daily", "next_run_at": past.isoformat(),
        },
        headers=cli_headers,
    )
    assert created.status_code == 201
    sched_id = created.json()["id"]

    now = datetime.now(timezone.utc)
    with app.state.session_factory() as db:
        runs1 = operations.run_due_schedules(db, app.state.supervisor, now=now)
        assert len(runs1) == 1
        # Running immediately again with same clock MUST NOT duplicate execution
        runs2 = operations.run_due_schedules(db, app.state.supervisor, now=now)
        assert len(runs2) == 0

    _wait_job(client, runs1[0]["job_id"], cli_headers)
    hist_runs = client.get(f"/api/v1/schedules/{sched_id}/runs", headers=cli_headers).json()
    assert len(hist_runs) == 1

    # Monitoring overview reflects real state
    mon = client.get("/api/v1/monitoring/overview", headers=cli_headers).json()
    assert mon["active_schedules"] == 1
    assert mon["total_projects"] >= 1


def test_stage5_cli_commands_registered() -> None:
    runner = CliRunner()
    h = runner.invoke(cli_main, ["--help"])
    assert h.exit_code == 0
    for cmd in ("history", "verify", "notifications", "schedules", "run-schedules", "monitoring"):
        assert cmd in h.output
