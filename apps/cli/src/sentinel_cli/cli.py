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
        trust_env=False,  # Never route local B2 bearer token through HTTP_PROXY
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
    """Sentinel Stage 1 CLI (uses shared Sentinel Core API; mock adapters only)."""
    ctx.ensure_object(dict)
    ctx.obj["api_url"] = api_url
    ctx.obj["token_file"] = token_file


@main.command()
def version() -> None:
    """Print Sentinel CLI version."""
    click.echo(f"sentinel {__version__} (stage1-mock-only)")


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
def projects(ctx: click.Context) -> None:
    """List projects."""
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/projects")
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.pass_context
def assets(ctx: click.Context, project_id: str | None) -> None:
    """List assets."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/assets", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.pass_context
def jobs(ctx: click.Context, project_id: str | None) -> None:
    """List scan jobs."""
    params = {"project_id": project_id} if project_id else None
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/jobs", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command()
@click.option("--project-id", default=None)
@click.option("--severity", default=None)
@click.pass_context
def findings(ctx: click.Context, project_id: str | None, severity: str | None) -> None:
    """List normalized findings."""
    params: dict[str, Any] = {}
    if project_id:
        params["project_id"] = project_id
    if severity:
        params["severity"] = severity
    with _client(ctx.obj["api_url"], ctx.obj["token_file"]) as client:
        resp = client.get("/api/v1/findings", params=params)
        resp.raise_for_status()
        click.echo(json.dumps(resp.json(), indent=2))


@main.command("mock-scan")
@click.option("--project-id", required=True)
@click.option("--scope-id", required=True)
@click.option("--target", required=True)
@click.option("--scenario", default="standard", type=click.Choice(["standard", "canary_secret", "fail", "slow"]))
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


if __name__ == "__main__":
    main()
