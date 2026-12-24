"""Sentinel CLI — shares the exact same core backend API & database as Web UI."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import click
import httpx

from sentinel import __version__
from sentinel.security.local_api import LocalAuthManager

DEFAULT_API = "http://127.0.0.1:8000"


def _read_cli_headers(token_file: Path, api_url: str) -> dict[str, str]:
    mgr = LocalAuthManager(
        instance_id="cli-client",
        port=8000,
        token_path=token_file,
        token_file_enabled=True,
    )
    token = mgr.read_cli_token_from_file()
    return {"Authorization": f"Bearer {token}"}


def _client(api_url: str, token_file: Path) -> httpx.Client:
    headers = _read_cli_headers(token_file, api_url)
    return httpx.Client(
        base_url=api_url.rstrip("/"),
        headers=headers,
        timeout=15.0,
        trust_env=False,
    )


@click.group()
@click.option("--api-url", default=DEFAULT_API, envvar="SENTINEL_API_URL", show_default=True)
@click.option(
    "--token-file",
    type=click.Path(path_type=Path),
    default=Path("data/instances/default-local/runtime.token"),
    envvar="SENTINEL_TOKEN_FILE",
    show_default=True,
)
@click.pass_context
def main(ctx: click.Context, api_url: str, token_file: Path) -> None:
    """Sentinel Stage 2 CLI (uses shared Sentinel Core API; mock adapters only)."""
    ctx.ensure_object(dict)
    ctx.obj["api_url"] = api_url
    ctx.obj["token_file"] = token_file


@main.command()
def version() -> None:
    """Print Sentinel CLI version."""
    click.echo(f"sentinel {__version__} (stage2-mock-only)")


@main.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show Sentinel system status from the shared backend."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/system/status")
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.pass_context
def gates(ctx: click.Context) -> None:
    """Inspect formal Stage 3 security gates and WSL2 worker status."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/security/gates")
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.pass_context
def scanners(ctx: click.Context) -> None:
    """Inspect mock and gated Stage 3 scanner capabilities."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/scanners/capabilities")
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.pass_context
def projects(ctx: click.Context) -> None:
    """List projects."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/projects")
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.option("--asset-type", default=None)
@click.option("--q", "query", default=None)
@click.pass_context
def assets(ctx: click.Context, project_id: str | None, asset_type: str | None, query: str | None) -> None:
    """List/filter assets."""
    params: dict[str, Any] = {}
    if project_id:
        params["project_id"] = project_id
    if asset_type:
        params["asset_type"] = asset_type
    if query:
        params["q"] = query
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/assets", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.option("--status", "job_status", default=None)
@click.pass_context
def jobs(ctx: click.Context, project_id: str | None, job_status: str | None) -> None:
    """List scan jobs."""
    params: dict[str, Any] = {}
    if project_id:
        params["project_id"] = project_id
    if job_status:
        params["status"] = job_status
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/jobs", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.option("--severity", default=None)
@click.option("--status", "finding_status", default=None)
@click.option("--category", default=None)
@click.option("--q", "query", default=None)
@click.pass_context
def findings(
    ctx: click.Context,
    project_id: str | None,
    severity: str | None,
    finding_status: str | None,
    category: str | None,
    query: str | None,
) -> None:
    """List/search normalized findings."""
    params: dict[str, Any] = {}
    if project_id:
        params["project_id"] = project_id
    if severity:
        params["severity"] = severity
    if finding_status:
        params["status"] = finding_status
    if category:
        params["category"] = category
    if query:
        params["q"] = query
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/findings", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("finding")
@click.argument("finding_id")
@click.pass_context
def finding_detail(ctx: click.Context, finding_id: str) -> None:
    """Inspect full detail, evidence metadata, comments, and related findings."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get(f"/api/v1/findings/{finding_id}")
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("triage")
@click.argument("finding_id")
@click.option("--status", "finding_status", default=None)
@click.option("--severity", default=None)
@click.option("--priority", default=None, type=click.Choice(["P1", "P2", "P3", "P4"]))
@click.option("--note", default=None)
@click.pass_context
def triage_finding(
    ctx: click.Context,
    finding_id: str,
    finding_status: str | None,
    severity: str | None,
    priority: str | None,
    note: str | None,
) -> None:
    """Update triage status, severity, priority, or notes for a finding."""
    payload: dict[str, Any] = {}
    if finding_status is not None:
        payload["status"] = finding_status
    if severity is not None:
        payload["severity"] = severity
    if priority is not None:
        payload["priority"] = priority
    if note is not None:
        payload["triage_notes"] = note
    if not payload:
        click.echo("Provide at least one field to update.", err=True)
        sys.exit(1)
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.patch(f"/api/v1/findings/{finding_id}", json=payload)
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("mock-scan")
@click.option("--project-id", required=True)
@click.option("--scope-id", required=True)
@click.option("--target", required=True)
@click.option(
    "--scenario",
    default="standard",
    type=click.Choice(
        [
            "standard",
            "web_api",
            "code_security",
            "dependency_security",
            "sarif_sample",
            "canary_secret",
            "fail",
            "slow",
        ]
    ),
)
@click.option("--sync", "run_sync", is_flag=True, default=False)
@click.pass_context
def mock_scan(
    ctx: click.Context,
    project_id: str,
    scope_id: str,
    target: str,
    scenario: str,
    run_sync: bool,
) -> None:
    """Submit a synthetic mock scan through the shared Sentinel API."""
    payload = {
        "project_id": project_id,
        "scope_id": scope_id,
        "adapter_id": "mock",
        "target": target,
        "initiated_via": "cli",
        "options": {"scenario": scenario},
    }
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.post("/api/v1/jobs", json=payload)
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        job = resp.json()
        if run_sync:
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                poll = client.get(f"/api/v1/jobs/{job['id']}")
                if poll.status_code >= 400:
                    click.echo(f"Polling failed with HTTP {poll.status_code}", err=True)
                    sys.exit(1)
                job = poll.json()
                if job.get("status") in {"Succeeded", "Failed", "Cancelled", "TimedOut", "Interrupted"}:
                    break
                time.sleep(0.15)
        click.echo(json.dumps(job, indent=2))


@main.command("reports")
@click.option("--project-id", default=None)
@click.pass_context
def list_reports(ctx: click.Context, project_id: str | None) -> None:
    """List generated reports."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/reports", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("export-report")
@click.option("--project-id", required=True)
@click.option("--title", default="CLI Summary Report")
@click.option("--format", "fmt", default="json", type=click.Choice(["json", "html"]))
@click.option("--output", type=click.Path(path_type=Path), default=None)
@click.pass_context
def export_report(
    ctx: click.Context,
    project_id: str,
    title: str,
    fmt: str,
    output: Path | None,
) -> None:
    """Generate and export a JSON or XSS-safe HTML report."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        created = client.post(
            "/api/v1/reports",
            json={"project_id": project_id, "title": title, "format": fmt},
        )
        if created.status_code >= 400:
            click.echo(f"Report creation failed with HTTP {created.status_code}", err=True)
            sys.exit(1)
        report_id = created.json()["id"]
        exported = client.get(f"/api/v1/reports/{report_id}/export", params={"format": fmt})
        if exported.status_code >= 400:
            click.echo(f"Report export failed with HTTP {exported.status_code}", err=True)
            sys.exit(1)
        if output is not None:
            output.write_text(exported.text, encoding="utf-8")
            click.echo(f"Exported {fmt.upper()} report {report_id[:8]} to {output}")
        else:
            click.echo(exported.text)


@main.command()
@click.option("--project-id", default=None)
@click.pass_context
def posture(ctx: click.Context, project_id: str | None) -> None:
    """Show Stage 4 security posture & risk summary."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/analytics/posture", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("project-risk")
@click.argument("project_id")
@click.pass_context
def project_risk(ctx: click.Context, project_id: str) -> None:
    """Show project-level security intelligence and coverage."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get(f"/api/v1/analytics/projects/{project_id}")
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("asset-risk")
@click.option("--project-id", default=None)
@click.pass_context
def asset_risk(ctx: click.Context, project_id: str | None) -> None:
    """Show asset-level criticality, exposure, coverage, and risk."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/analytics/assets", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.pass_context
def recurring(ctx: click.Context, project_id: str | None) -> None:
    """List recurring findings across assessments."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/analytics/recurring", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.argument("base_job_id")
@click.argument("target_job_id")
@click.pass_context
def compare(ctx: click.Context, base_job_id: str, target_job_id: str) -> None:
    """Compare two assessment jobs using stable finding fingerprints."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get(
            "/api/v1/analytics/compare",
            params={"base_job_id": base_job_id, "target_job_id": target_job_id},
        )
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.pass_context
def remediation(ctx: click.Context, project_id: str | None) -> None:
    """Show grouped remediation intelligence and overdue counts."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/analytics/remediation", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.argument("finding_id")
@click.pass_context
def risk(ctx: click.Context, finding_id: str) -> None:
    """Show deterministic risk score explanation for a finding."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get(f"/api/v1/findings/{finding_id}/risk")
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.argument("finding_id")
@click.pass_context
def history(ctx: click.Context, finding_id: str) -> None:
    """Show durable status-transition history for a finding."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get(f"/api/v1/findings/{finding_id}/history")
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.argument("finding_id")
@click.option("--note", default="")
@click.pass_context
def verify(ctx: click.Context, finding_id: str, note: str) -> None:
    """Verify a finding currently in Fixed status."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.post(f"/api/v1/findings/{finding_id}/verify", json={"note": note})
        if resp.status_code >= 400:
            click.echo(f"Request failed with HTTP {resp.status_code}", err=True)
            sys.exit(1)
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--unread-only", is_flag=True, default=False)
@click.pass_context
def notifications(ctx: click.Context, unread_only: bool) -> None:
    """List internal Sentinel notifications."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/notifications", params={"unread_only": unread_only})
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.pass_context
def schedules(ctx: click.Context, project_id: str | None) -> None:
    """List scheduled mock assessments."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/schedules", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("run-schedules")
@click.pass_context
def run_schedules(ctx: click.Context) -> None:
    """Execute all due enabled mock assessment schedules."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.post("/api/v1/schedules/run-due")
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--stale-days", default=7, type=int)
@click.pass_context
def monitoring(ctx: click.Context, stale_days: int) -> None:
    """Show project/asset freshness and operational monitoring overview."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/monitoring/overview", params={"stale_days": stale_days})
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


if __name__ == "__main__":
    main()
