"""Stage 2 mock-first workflow tests: CRUD, SARIF, triage, XSS-safe reports, persistence, CLI."""

from __future__ import annotations

import json
import time
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from sentinel.configuration.settings import Settings
from sentinel.main import create_app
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


def test_stage2_project_scope_asset_crud(client: TestClient, cli_headers: dict[str, str]) -> None:
    p = client.post("/api/v1/projects", json={"name": "Alpha", "description": "Initial"}, headers=cli_headers)
    assert p.status_code == 201
    pid = p.json()["id"]

    # Overview & update
    ov = client.get(f"/api/v1/projects/{pid}", headers=cli_headers)
    assert ov.status_code == 200
    assert ov.json()["project"]["name"] == "Alpha"

    upd = client.patch(f"/api/v1/projects/{pid}", json={"name": "Alpha v2", "description": "Edited"}, headers=cli_headers)
    assert upd.status_code == 200
    assert upd.json()["name"] == "Alpha v2"

    # Scope create, update, and delete guard
    sc = client.post(
        "/api/v1/scopes",
        json={
            "project_id": pid,
            "name": "Local Scope",
            "allowed_targets": ["http://127.0.0.1:18080/"],
            "allow_private_local_lab": True,
            "authorization_basis": "Owner local test",
        },
        headers=cli_headers,
    )
    assert sc.status_code == 201
    sid = sc.json()["id"]

    sc_upd = client.patch(
        f"/api/v1/scopes/{sid}",
        json={"excluded_targets": ["https://excluded.example.com"]},
        headers=cli_headers,
    )
    assert sc_upd.status_code == 200
    assert "https://excluded.example.com" in sc_upd.json()["excluded_targets"]

    # Asset CRUD + search + filter + conflict
    a1 = client.post(
        "/api/v1/assets",
        json={"project_id": pid, "asset_type": "package", "value": "mock-urllib==1.2.3"},
        headers=cli_headers,
    )
    assert a1.status_code == 201
    aid = a1.json()["id"]

    a2 = client.post(
        "/api/v1/assets",
        json={"project_id": pid, "asset_type": "repository", "value": "repo://sentinel-demo"},
        headers=cli_headers,
    )
    assert a2.status_code == 201

    assert len(client.get(f"/api/v1/assets?project_id={pid}&asset_type=package", headers=cli_headers).json()) == 1
    assert len(client.get(f"/api/v1/assets?project_id={pid}&q=urllib", headers=cli_headers).json()) == 1

    dup = client.patch(
        f"/api/v1/assets/{a2.json()['id']}",
        json={"asset_type": "package", "value": "mock-urllib==1.2.3"},
        headers=cli_headers,
    )
    assert dup.status_code == 409

    assert client.delete(f"/api/v1/assets/{aid}", headers=cli_headers).status_code == 200

    # Launch a job so scope delete returns 409
    j = client.post(
        "/api/v1/jobs",
        json={"project_id": pid, "scope_id": sid, "adapter_id": "mock", "target": "http://127.0.0.1:18080/"},
        headers=cli_headers,
    )
    assert j.status_code == 201
    _wait_job(client, j.json()["id"], cli_headers)
    assert client.delete(f"/api/v1/scopes/{sid}", headers=cli_headers).status_code == 409

    # Safe project delete removes project and owned records
    assert client.delete(f"/api/v1/projects/{pid}", headers=cli_headers).status_code == 200
    assert client.get(f"/api/v1/projects/{pid}", headers=cli_headers).status_code == 404


def test_stage2_code_dependency_sarif_triage_and_xss_safe_reports(client: TestClient, cli_headers: dict[str, str]) -> None:
    p = client.post("/api/v1/projects", json={"name": "Stage 2 Full"}, headers=cli_headers)
    pid = p.json()["id"]
    sc = client.post(
        "/api/v1/scopes",
        json={
            "project_id": pid,
            "name": "Local",
            "allowed_targets": ["http://127.0.0.1:18080/", "repo://demo"],
            "allow_private_local_lab": True,
            "authorization_basis": "Stage 2 test",
        },
        headers=cli_headers,
    )
    sid = sc.json()["id"]

    # Code & Dependency mock assessments
    j_code = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid, "scope_id": sid, "adapter_id": "mock",
            "target": "repo://demo", "options": {"scenario": "code_security"},
        },
        headers=cli_headers,
    )
    assert _wait_job(client, j_code.json()["id"], cli_headers)["status"] == "Succeeded"

    j_dep = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid, "scope_id": sid, "adapter_id": "mock",
            "target": "repo://demo", "options": {"scenario": "dependency_security"},
        },
        headers=cli_headers,
    )
    assert _wait_job(client, j_dep.json()["id"], cli_headers)["status"] == "Succeeded"

    # Untrusted SARIF import containing XSS payload & canary secret
    sarif_payload = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mock-sarif",
                        "rules": [
                            {
                                "id": "SARIF-XSS-1",
                                "shortDescription": {"text": '<script>alert("xss")</script> Reflected Sink'},
                                "help": {"text": "Escape HTML output."},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "SARIF-XSS-1",
                        "level": "error",
                        "message": {"text": "Authorization: Bearer CANARY_SARIF_TOK_999 <img src=x onerror=alert(1)>"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "web/view.tsx"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    imp1 = client.post(
        "/api/v1/findings/import-sarif",
        json={"project_id": pid, "sarif": sarif_payload},
        headers=cli_headers,
    )
    assert imp1.status_code == 201
    assert imp1.json()["created"] == 1

    # Re-importing deduplicates
    imp2 = client.post(
        "/api/v1/findings/import-sarif",
        json={"project_id": pid, "sarif": sarif_payload},
        headers=cli_headers,
    )
    assert imp2.json()["deduplicated"] == 1

    # Filtering & sorting
    all_f = client.get(f"/api/v1/findings?project_id={pid}&sort=severity", headers=cli_headers).json()
    assert len(all_f) == 5
    assert "CANARY_SARIF_TOK_999" not in json.dumps(all_f)
    assert len(client.get(f"/api/v1/findings?project_id={pid}&category=Code", headers=cli_headers).json()) == 2
    assert len(client.get(f"/api/v1/findings?project_id={pid}&category=Dependency", headers=cli_headers).json()) == 2

    # Finding detail, triage, comment & bulk status
    f0 = all_f[0]
    triaged = client.patch(
        f"/api/v1/findings/{f0['id']}",
        json={"status": "Triaged", "priority": "P1", "triage_notes": "Checked token=CANARY_NOTE_777"},
        headers=cli_headers,
    )
    assert triaged.status_code == 200
    assert triaged.json()["status"] == "Triaged"
    assert "CANARY_NOTE_777" not in triaged.json()["triage_notes"]

    cmt = client.post(
        f"/api/v1/findings/{f0['id']}/comments",
        json={"body": "Escalated for Stage 2 demo."},
        headers=cli_headers,
    )
    assert cmt.status_code == 201

    detail = client.get(f"/api/v1/findings/{f0['id']}", headers=cli_headers).json()
    assert len(detail["comments"]) == 1
    assert len(detail["audit_history"]) >= 2

    # Evidence detail endpoint
    ev_list = client.get(f"/api/v1/evidence?project_id={pid}", headers=cli_headers).json()
    assert len(ev_list) >= 1
    ev_detail = client.get(f"/api/v1/evidence/{ev_list[0]['id']}", headers=cli_headers)
    assert ev_detail.status_code == 200
    assert ev_detail.json()["redaction_status"] == "redacted"
    assert "sk-SENTINELCANARYKEY777666555" not in json.dumps(ev_detail.json())

    # Bulk status
    bulk = client.post(
        "/api/v1/findings/bulk-status",
        json={"finding_ids": [all_f[1]["id"], all_f[2]["id"]], "status": "Triaged"},
        headers=cli_headers,
    )
    assert bulk.status_code == 200
    assert len(bulk.json()["updated"]) == 2

    # Reports: JSON & XSS-safe HTML export
    rep = client.post(
        "/api/v1/reports",
        json={"project_id": pid, "title": "Stage 2 Report", "format": "html"},
        headers=cli_headers,
    )
    assert rep.status_code == 201
    rid = rep.json()["id"]

    json_exp = client.get(f"/api/v1/reports/{rid}/export?format=json", headers=cli_headers)
    assert json_exp.status_code == 200
    assert json_exp.json()["schema_version"] == "sentinel-report/v1"
    assert json_exp.json()["summary"]["is_mock_data"] is True

    html_exp = client.get(f"/api/v1/reports/{rid}/export?format=html", headers=cli_headers)
    assert html_exp.status_code == 200
    assert "default-src 'none'" in html_exp.headers.get("Content-Security-Policy", "")
    # Verify XSS payloads were strictly escaped and canary secret absent!
    assert "<script>" not in html_exp.text
    assert "&lt;script&gt;" in html_exp.text
    assert "<img src=x" not in html_exp.text
    assert "CANARY_SARIF_TOK_999" not in html_exp.text


def test_stage2_persistence_across_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "database" / "persist.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        env="test",
        instance_id="persist-inst",
        port=8123,
        data_dir=tmp_path / "data",
        artifacts_dir=tmp_path / "artifacts",
        database_url=f"sqlite:///{db_path.as_posix()}",
    )

    app1 = create_app(cfg)
    with TestClient(app1, base_url="http://127.0.0.1:8123") as c1:
        hdrs = {"Authorization": f"Bearer {app1.state.auth_manager.read_cli_token_from_file()}"}
        p = c1.post("/api/v1/projects", json={"name": "Persistent Project"}, headers=hdrs)
        assert p.status_code == 201
        pid = p.json()["id"]

    # Restart completely new app pointing at the same SQLite DB
    app2 = create_app(cfg)
    with TestClient(app2, base_url="http://127.0.0.1:8123") as c2:
        hdrs2 = {"Authorization": f"Bearer {app2.state.auth_manager.read_cli_token_from_file()}"}
        got = c2.get(f"/api/v1/projects/{pid}", headers=hdrs2)
        assert got.status_code == 200
        assert got.json()["project"]["name"] == "Persistent Project"


def test_stage2_cli_commands_registered() -> None:
    runner = CliRunner()
    h = runner.invoke(cli_main, ["--help"])
    assert h.exit_code == 0
    for cmd in ("projects", "assets", "jobs", "findings", "finding", "triage", "mock-scan", "reports", "export-report"):
        assert cmd in h.output
