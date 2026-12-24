"""Stage 4 analytics, deterministic risk scoring, recurrence, comparison, and remediation tests."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from click.testing import CliRunner
from fastapi.testclient import TestClient

from sentinel.domain.enrichment import LocalManualEnrichmentProvider
from sentinel.domain.risk_scoring import SCORING_MODEL_VERSION, calculate_finding_risk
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


def test_risk_scoring_determinism_missing_context_and_statuses() -> None:
    s1 = calculate_finding_risk(
        severity="High",
        confidence="High",
        status="Open",
        occurrence_count=1,
        asset_criticality="unknown",
        asset_exposure="unknown",
        exploitability="unknown",
    )
    s2 = calculate_finding_risk(
        severity="High",
        confidence="High",
        status="Open",
        occurrence_count=1,
        asset_criticality="unknown",
        asset_exposure="unknown",
        exploitability="unknown",
    )
    assert s1 == s2
    assert s1.scoring_version == SCORING_MODEL_VERSION
    assert set(s1.missing_context) == {"asset_criticality", "asset_exposure", "exploitability"}

    # Critical internet-facing recurring finding scores higher than base unknown
    boosted = calculate_finding_risk(
        severity="High",
        confidence="Verified",
        status="Open",
        occurrence_count=4,
        asset_criticality="critical",
        asset_exposure="internet_facing",
        exploitability="poc_available",
    )
    assert boosted.score > s1.score
    assert boosted.band == "Critical"
    assert boosted.missing_context == []

    # Fixed and False Positive -> active score 0.0 (technical_score preserved);
    # Accepted Risk -> preserves FULL technical risk score with risk_accepted=True!
    fixed = calculate_finding_risk(severity="Critical", status="Fixed")
    assert fixed.score == 0.0 and fixed.technical_score > 0.0 and fixed.risk_accepted is False
    fp = calculate_finding_risk(severity="Critical", status="False Positive")
    assert fp.score == 0.0 and fp.technical_score > 0.0
    accepted = calculate_finding_risk(severity="Critical", status="Accepted Risk")
    open_crit = calculate_finding_risk(severity="Critical", status="Open")
    assert accepted.score == open_crit.score
    assert accepted.technical_score == open_crit.technical_score
    assert accepted.band == open_crit.band
    assert accepted.risk_accepted is True


def test_local_manual_enrichment_disabled_externally() -> None:
    prov = LocalManualEnrichmentProvider()
    assert prov.external_enabled is False
    assert prov.lookup("CVE-2026-0001") is None
    prov.put_local_metadata("CVE-2026-0001", {"note": "owner-supplied"})
    rec = prov.lookup("CVE-2026-0001")
    assert rec is not None and rec.source_kind == "local_manual" and rec.is_verified_external is False


def test_stage4_posture_compare_reopened_overdue_and_asset_recalc(
    client: TestClient, cli_headers: dict[str, str]
) -> None:
    p = client.post("/api/v1/projects", json={"name": "Stage 4 Intel"}, headers=cli_headers)
    assert p.status_code == 201
    pid = p.json()["id"]
    sc = client.post(
        "/api/v1/scopes",
        json={
            "project_id": pid,
            "name": "Local",
            "allowed_targets": ["http://127.0.0.1:18080/"],
            "allow_private_local_lab": True,
            "authorization_basis": "Stage 4 synthetic test",
        },
        headers=cli_headers,
    )
    sid = sc.json()["id"]

    # Job 1: standard (MOCK-HDR-001, MOCK-HDR-002)
    j1 = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid, "scope_id": sid, "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/", "options": {"scenario": "standard"},
        },
        headers=cli_headers,
    )
    j1_id = j1.json()["id"]
    assert _wait_job(client, j1_id, cli_headers)["status"] == "Succeeded"

    findings = client.get(f"/api/v1/findings?project_id={pid}", headers=cli_headers).json()
    hdr1 = next(f for f in findings if f["source_rule_id"] == "MOCK-HDR-001")
    base_risk = hdr1["risk_score"]
    assert base_risk > 0

    # Mark MOCK-HDR-001 Fixed, then run Job 2 (canary_secret) -> must auto-reopen & add MOCK-SEC-999!
    assert client.patch(
        f"/api/v1/findings/{hdr1['id']}",
        json={"status": "Fixed"},
        headers=cli_headers,
    ).status_code == 200

    j2 = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid, "scope_id": sid, "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/", "options": {"scenario": "canary_secret"},
        },
        headers=cli_headers,
    )
    j2_id = j2.json()["id"]
    assert _wait_job(client, j2_id, cli_headers)["status"] == "Succeeded"

    reopened = client.get(f"/api/v1/findings/{hdr1['id']}", headers=cli_headers).json()["finding"]
    assert reopened["status"] == "Reopened"
    assert reopened["occurrence_count"] == 2

    # Assessment comparison
    cmp_r = client.get(f"/api/v1/analytics/compare?base_job_id={j1_id}&target_job_id={j2_id}", headers=cli_headers)
    assert cmp_r.status_code == 200
    cmp_data = cmp_r.json()
    assert cmp_data["summary"]["newly_discovered"] == 1
    assert cmp_data["summary"]["recurring"] == 2
    assert cmp_data["summary"]["resolved"] == 0

    # Updating asset criticality/exposure recalculates risk score upward!
    asset_id = reopened["asset_id"]
    upd_a = client.patch(
        f"/api/v1/assets/{asset_id}",
        json={"criticality": "critical", "exposure": "internet_facing", "tags": ["tier-1"]},
        headers=cli_headers,
    )
    assert upd_a.status_code == 200
    risk_expl = client.get(f"/api/v1/findings/{hdr1['id']}/risk", headers=cli_headers).json()
    assert risk_expl["score"] > base_risk

    # Set an overdue remediation due date
    past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    assert client.patch(
        f"/api/v1/findings/{hdr1['id']}",
        json={"remediation_due_at": past, "remediation_status": "In Progress"},
        headers=cli_headers,
    ).status_code == 200

    # Analytics endpoints
    rem = client.get(f"/api/v1/analytics/remediation?project_id={pid}", headers=cli_headers).json()
    assert rem["overdue_count"] == 1

    rec = client.get(f"/api/v1/analytics/recurring?project_id={pid}", headers=cli_headers).json()
    assert len(rec) == 2

    proj_intel = client.get(f"/api/v1/analytics/projects/{pid}", headers=cli_headers).json()
    assert proj_intel["assessment_coverage_pct"] == 100.0
    assert proj_intel["max_risk_score"] > 0

    asset_intel = client.get(f"/api/v1/analytics/assets?project_id={pid}", headers=cli_headers).json()
    assert len(asset_intel) == 1 and asset_intel[0]["assessed"] is True

    posture = client.get(f"/api/v1/analytics/posture?project_id={pid}", headers=cli_headers).json()
    assert posture["totals"]["recurring"] == 2
    assert posture["totals"]["overdue_remediation"] == 1
    assert posture["is_mock_data"] is True


def test_stage4_cli_commands_registered() -> None:
    runner = CliRunner()
    h = runner.invoke(cli_main, ["--help"])
    assert h.exit_code == 0
    for cmd in ("posture", "project-risk", "asset-risk", "recurring", "compare", "remediation", "risk"):
        assert cmd in h.output
