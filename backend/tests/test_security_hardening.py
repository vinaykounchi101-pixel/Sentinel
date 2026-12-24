"""Focused Stage 1 Security Hardening regression & acceptance tests (Priorities 1-6).

All tests use synthetic canary values and mock adapters ONLY.
Zero real scanners are executed (`allow_real_scanners=false`).
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from sentinel.application import services
from sentinel.infrastructure.orm import AssetORM, AuditEventORM, FindingORM, ReportORM, ScanJobORM
from sentinel.security.local_api import LocalAuthManager, _dpapi_protect, _dpapi_unprotect
from sentinel.security.middleware import LocalApiSecurityMiddleware
from sentinel.security.paths import (
    SecurityStorageError,
    apply_current_user_only_acl,
    atomic_write_protected_bytes,
)
from sentinel.security.redaction import REDACTED, redact_text
from sentinel.security.scope import NetworkTargetPolicy, ScopeViolationError, validate_target_for_scope


# --- Helpers ---

def _setup_project_and_scope(client: TestClient, cli_headers: dict[str, str], *, allowed=None, allow_local=True) -> tuple[str, str]:
    p = client.post("/api/v1/projects", json={"name": "Hardening Test Project"}, headers=cli_headers)
    assert p.status_code == 201
    pid = p.json()["id"]
    s = client.post(
        "/api/v1/scopes",
        json={
            "project_id": pid,
            "name": "Test Scope",
            "allowed_targets": allowed or ["http://127.0.0.1:18080/"],
            "allow_private_local_lab": allow_local,
            "authorization_basis": "Synthetic security hardening test",
        },
        headers=cli_headers,
    )
    assert s.status_code == 201
    return pid, s.json()["id"]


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


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return bool(ok and exit_code.value == STILL_ACTIVE)
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


# --- Priority 1: Worker lifecycle & process supervision ---

def test_p1_worker_ignores_cancel_is_force_terminated(client: TestClient, cli_headers: dict[str, str], app) -> None:
    pid, sid = _setup_project_and_scope(client, cli_headers)
    r = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid,
            "scope_id": sid,
            "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "options": {"scenario": "ignore_cancel", "duration_seconds": 30.0, "timeout_seconds": 1},
        },
        headers=cli_headers,
    )
    assert r.status_code == 201
    job_id = r.json()["id"]
    done = _wait_job(client, job_id, cli_headers, timeout=10.0)
    assert done["status"] == "TimedOut"
    # Temp workspace cleaned up in supervisor finally block after confirmed termination
    temp_dir = app.state.settings.temp_workspace_root / job_id
    cleanup_deadline = time.monotonic() + 2.0
    while temp_dir.exists() and time.monotonic() < cleanup_deadline:
        time.sleep(0.05)
    assert not temp_dir.exists()


def test_p1_worker_spawn_child_tree_terminated_on_cancel(client: TestClient, cli_headers: dict[str, str], app) -> None:
    pid, sid = _setup_project_and_scope(client, cli_headers)
    r = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid,
            "scope_id": sid,
            "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "options": {"scenario": "spawn_child", "duration_seconds": 30.0, "ignore_cancel": True},
        },
        headers=cli_headers,
    )
    assert r.status_code == 201
    job_id = r.json()["id"]

    # Wait until child PID is recorded by supervisor
    child_pids: list[int] = []
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline and not child_pids:
        child_pids = app.state.supervisor.get_recorded_child_pids(job_id)
        if not child_pids:
            time.sleep(0.05)
    assert child_pids, "Expected worker to spawn and report a synthetic child PID"
    child_pid = child_pids[0]

    # Cancel job — must terminate entire process tree (including child!)
    cancel_r = client.post(f"/api/v1/jobs/{job_id}/cancel", headers=cli_headers)
    assert cancel_r.status_code == 200
    done = _wait_job(client, job_id, cli_headers, timeout=10.0)
    assert done["status"] == "Cancelled"
    time.sleep(0.2)
    assert not _pid_alive(child_pid), f"Orphaned child PID {child_pid} still alive after cancel!"
    assert not (app.state.settings.temp_workspace_root / job_id).exists()


def test_p1_worker_crash_handled_cleanly(client: TestClient, cli_headers: dict[str, str], app) -> None:
    pid, sid = _setup_project_and_scope(client, cli_headers)
    r = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid,
            "scope_id": sid,
            "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "options": {"scenario": "crash"},
        },
        headers=cli_headers,
    )
    assert r.status_code == 201
    done = _wait_job(client, r.json()["id"], cli_headers)
    assert done["status"] == "Failed"
    assert done["exit_code"] == 42
    assert not (app.state.settings.temp_workspace_root / r.json()["id"]).exists()


def test_p1_user_run_sync_ignored_in_api(client: TestClient, cli_headers: dict[str, str]) -> None:
    pid, sid = _setup_project_and_scope(client, cli_headers)
    r = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid,
            "scope_id": sid,
            "adapter_id": "mock",
            "target": "http://127.0.0.1:18080/",
            "options": {"scenario": "slow", "duration_seconds": 3.0, "run_sync": True},
        },
        headers=cli_headers,
    )
    assert r.status_code == 201
    # Must return immediately as Queued (not block synchronously!)
    assert r.json()["status"] == "Queued"
    client.post(f"/api/v1/jobs/{r.json()['id']}/cancel", headers=cli_headers)
    _wait_job(client, r.json()["id"], cli_headers)


# --- Priority 2: SSRF, DNS rebinding & redirect enforcement ---

def test_p2_alternate_ip_and_metadata_hostnames_blocked() -> None:
    for blocked in (
        "http://2130706433/",  # decimal 127.0.0.1
        "http://0x7f000001/",  # hex 127.0.0.1
        "http://0177.0.0.1/",  # octal 127.0.0.1
        "http://127.1/",       # short loopback
        "http://[::ffff:127.0.0.1]/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.170.2/v2/credentials/",
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "ftp://example.com/",
    ):
        with pytest.raises(ScopeViolationError):
            validate_target_for_scope(
                blocked,
                allowed_targets=[blocked],
                allow_private_local_lab=False,
                resolve_dns=False,
            )


def test_p2_dns_resolution_rebinding_and_redirects() -> None:
    # Public authorized hostname resolving to public IP succeeds and pins IP
    policy = NetworkTargetPolicy(
        allowed_targets=["https://app.example.com"],
        allow_private_local_lab=False,
        max_redirects=2,
        dns_resolver=lambda host, _port: ["93.184.216.34"] if host == "app.example.com" else ["127.0.0.1"],
    )
    pinned = policy.resolve_and_pin_target("https://app.example.com/start")
    assert pinned.pinned_ip == "93.184.216.34"
    policy.assert_pinned_connection_unchanged(pinned, "93.184.216.34")

    # DNS rebinding: connection IP changes to a private/different IP -> rejected!
    with pytest.raises(ScopeViolationError):
        policy.assert_pinned_connection_unchanged(pinned, "10.0.0.5")
    with pytest.raises(ScopeViolationError):
        policy.assert_pinned_connection_unchanged(pinned, "198.51.100.10")

    # Hostname resolving to prohibited IP -> rejected!
    evil_dns_policy = NetworkTargetPolicy(
        allowed_targets=["https://rebind.example.com"],
        allow_private_local_lab=False,
        dns_resolver=lambda _host, _port: ["93.184.216.34", "169.254.169.254"],
    )
    with pytest.raises(ScopeViolationError):
        evil_dns_policy.resolve_and_pin_target("https://rebind.example.com/")

    # Redirect from authorized host to private IP -> rejected!
    with pytest.raises(ScopeViolationError):
        policy.validate_redirect_hop(
            current_url="https://app.example.com/a",
            location_header="http://127.0.0.1/admin",
            visited_urls={"https://app.example.com/a"},
            redirect_count=0,
        )

    # Redirect to different unauthorized hostname -> rejected!
    with pytest.raises(ScopeViolationError):
        policy.validate_redirect_hop(
            current_url="https://app.example.com/a",
            location_header="https://other.example.org/",
            visited_urls={"https://app.example.com/a"},
            redirect_count=0,
        )

    # Redirect loop -> rejected!
    with pytest.raises(ScopeViolationError):
        policy.validate_redirect_hop(
            current_url="https://app.example.com/a",
            location_header="https://app.example.com/a",
            visited_urls={"https://app.example.com/a"},
            redirect_count=0,
        )

    # Excessive redirects -> rejected!
    with pytest.raises(ScopeViolationError):
        policy.validate_redirect_hop(
            current_url="https://app.example.com/b",
            location_header="https://app.example.com/c",
            visited_urls={"https://app.example.com/a", "https://app.example.com/b"},
            redirect_count=2,
        )


# --- Priority 3: Context-aware secret redaction across persistence & responses ---

def test_p3_url_creds_and_query_params_redacted_without_corrupting_normal_urls() -> None:
    normal = "https://app.example.com/items?page=2&sort=asc"
    assert redact_text(normal) == normal

    leaky = (
        "https://alice:CANARY_URL_PASS@app.example.com/cb"
        "?api_key=CANARY_QS_KEY&access_token=CANARY_ACCESS_TOK&page=2#launch=CANARY_LAUNCH_CODE"
    )
    scrubbed = redact_text(leaky)
    for canary in ("CANARY_URL_PASS", "CANARY_QS_KEY", "CANARY_ACCESS_TOK", "CANARY_LAUNCH_CODE"):
        assert canary not in scrubbed
    assert "page=2" in scrubbed
    assert REDACTED in scrubbed


def test_p3_no_canary_secrets_in_db_api_or_reports(client: TestClient, cli_headers: dict[str, str], app) -> None:
    canary_pw = "CANARY_ASSET_PW_111"
    canary_qs = "CANARY_ASSET_QS_222"
    target = f"http://alice:{canary_pw}@127.0.0.1:18080/path?api_key={canary_qs}"
    pid, sid = _setup_project_and_scope(client, cli_headers, allowed=["http://127.0.0.1:18080/"])

    # Asset creation redacts before persistence
    a = client.post(
        "/api/v1/assets",
        json={"project_id": pid, "asset_type": "url", "value": target},
        headers=cli_headers,
    )
    assert a.status_code == 201
    assert canary_pw not in json.dumps(a.json())
    assert canary_qs not in json.dumps(a.json())

    # Job creation redacts target before persistence & audit
    j = client.post(
        "/api/v1/jobs",
        json={
            "project_id": pid,
            "scope_id": sid,
            "adapter_id": "mock",
            "target": target,
            "options": {"scenario": "canary_secret"},
        },
        headers=cli_headers,
    )
    assert j.status_code == 201
    assert canary_pw not in json.dumps(j.json())
    assert canary_qs not in json.dumps(j.json())
    done = _wait_job(client, j.json()["id"], cli_headers)
    assert done["status"] == "Succeeded"

    # Generate report
    rep = client.post(
        "/api/v1/reports",
        json={"project_id": pid, "title": f"Report token={canary_qs}", "format": "json"},
        headers=cli_headers,
    )
    assert rep.status_code == 201
    assert canary_qs not in json.dumps(rep.json())

    # Verify raw SQLite DB contains ZERO canary secrets
    db_path = Path(app.state.settings.database_url.replace("sqlite:///", ""))
    con = sqlite3.connect(str(db_path))
    try:
        dump = "\n".join(con.iterdump())
    finally:
        con.close()
    for canary in (
        canary_pw,
        canary_qs,
        "SENTINEL_CANARY_COOKIE_999",
        "SENTINEL_CANARY_BEARER_888",
        "sk-SENTINELCANARYKEY777666555",
    ):
        assert canary not in dump, f"Canary secret {canary} persisted in SQLite DB!"


# --- Priority 4: Streaming / chunked request body size enforcement ---

def _run_asgi_body(middleware: LocalApiSecurityMiddleware, *, headers: list[tuple[bytes, bytes]], chunks: list[bytes]) -> tuple[int, bool]:
    sent_messages: list[dict] = []
    handler_called = False

    async def dummy_app(scope, receive, send):
        nonlocal handler_called
        handler_called = True
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"ok":true}'})

    mw = LocalApiSecurityMiddleware(
        dummy_app,
        allowed_hosts={"127.0.0.1:8000"},
        allowed_origins={"http://127.0.0.1:3000"},
        max_request_bytes=64,
        body_read_timeout_seconds=1.0,
    )
    idx = 0

    async def receive():
        nonlocal idx
        if idx < len(chunks):
            chunk = chunks[idx]
            idx += 1
            return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        sent_messages.append(msg)

    scope = {"type": "http", "method": "POST", "path": "/test", "headers": headers}
    asyncio.run(mw(scope, receive, send))
    status = next(m["status"] for m in sent_messages if m["type"] == "http.response.start")
    return status, handler_called


def test_p4_actual_body_limit_chunked_exact_malformed_and_conflicting() -> None:
    base = [(b"host", b"127.0.0.1:8000"), (b"content-type", b"application/json")]

    # Exactly at limit (64 bytes) -> 200, reaches handler
    st, called = _run_asgi_body(None, headers=base + [(b"content-length", b"64")], chunks=[b"x" * 64])
    assert st == 200 and called is True

    # Above limit with Content-Length -> 413, NEVER reaches handler
    st, called = _run_asgi_body(None, headers=base + [(b"content-length", b"65")], chunks=[b"x" * 65])
    assert st == 413 and called is False

    # Chunked/streamed body above limit WITHOUT Content-Length -> 413, NEVER reaches handler
    st, called = _run_asgi_body(None, headers=base, chunks=[b"a" * 30, b"b" * 30, b"c" * 10])
    assert st == 413 and called is False

    # Spoofed small Content-Length with larger actual body -> 413, NEVER reaches handler
    st, called = _run_asgi_body(None, headers=base + [(b"content-length", b"10")], chunks=[b"z" * 100])
    assert st == 413 and called is False

    # Malformed Content-Length -> 400
    st, called = _run_asgi_body(None, headers=base + [(b"content-length", b"abc")], chunks=[b"{}"])
    assert st == 400 and called is False

    # Conflicting Content-Length headers -> 400
    st, called = _run_asgi_body(
        None,
        headers=base + [(b"content-length", b"10"), (b"content-length", b"20")],
        chunks=[b"{}"],
    )
    assert st == 400 and called is False


# --- Priority 5: Fail-safe ACL and DPAPI protection ---

def test_p5_acl_failure_fails_closed(tmp_path: Path) -> None:
    target = tmp_path / "sensitive.token"
    target.write_bytes(b"data")
    if sys.platform == "win32":
        with patch("win32security.SetNamedSecurityInfo", side_effect=OSError("Access denied")):
            with pytest.raises(SecurityStorageError):
                apply_current_user_only_acl(target, required=True)
    else:
        with patch("os.chmod", side_effect=OSError("Permission denied")):
            with pytest.raises(SecurityStorageError):
                apply_current_user_only_acl(target, required=True)


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI test applies to Windows only")
def test_p5_dpapi_failure_forbids_plaintext_fallback() -> None:
    with patch("win32crypt.CryptProtectData", side_effect=RuntimeError("DPAPI unavailable")):
        with pytest.raises(SecurityStorageError):
            _dpapi_protect(b"canary-token", require_dpapi=True)
    with pytest.raises(SecurityStorageError):
        _dpapi_unprotect(b"PLAIN_FALLBACK:canary-token", require_dpapi=True)


def test_p5_concurrent_token_init_and_diagnostics_no_secret(tmp_path: Path) -> None:
    token_path = tmp_path / "instances" / "t1" / "runtime.token"
    mgr = LocalAuthManager(instance_id="t1", port=8099, token_path=token_path)

    def _init(_i: int) -> str:
        return mgr.initialize_cli_token()

    with ThreadPoolExecutor(max_workers=6) as pool:
        tokens = list(pool.map(_init, range(6)))

    assert token_path.exists()
    diag = mgr.protection_diagnostics()
    assert diag["acl_applied"] is True
    for t in tokens:
        assert t not in json.dumps(diag)
    assert atomic_write_protected_bytes(tmp_path / "atomic.bin", b"ok", require_acl=True) is True


def test_p1_suspended_job_object_assign_failure_fails_closed(client: TestClient, cli_headers: dict[str, str]) -> None:
    """If Job Object assignment fails on a suspended worker, fail closed before resuming."""
    if sys.platform != "win32":
        pytest.skip("Windows CREATE_SUSPENDED + Job Object test")
    pid, sid = _setup_project_and_scope(client, cli_headers)
    with patch("sentinel.workers.supervisor.WindowsJobObject.assign_process", return_value=False):
        r = client.post(
            "/api/v1/jobs",
            json={
                "project_id": pid,
                "scope_id": sid,
                "adapter_id": "mock",
                "target": "http://127.0.0.1:18080/",
                "options": {"scenario": "standard"},
            },
            headers=cli_headers,
        )
        assert r.status_code == 201
        done = _wait_job(client, r.json()["id"], cli_headers, timeout=10.0)
        assert done["status"] == "Failed"
        assert "Job Object" in (done["error_message"] or "")


def test_p2_enforcement_level_explicit_and_non_mock_gate() -> None:
    policy = NetworkTargetPolicy(
        allowed_targets=["https://app.example.com"],
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    res = policy.resolve_and_pin_target("https://app.example.com/")
    assert res.enforcement_level == "pre_validation_only"
    assert res.connection_time_enforced is False

    # Mock adapters pass the Stage 1 gate
    policy.require_connection_time_enforcer(adapter_is_mock=True, has_enforcing_transport=False)
    # Non-mock adapters MUST fail closed without connection-time transport/proxy enforcement
    with pytest.raises(ScopeViolationError):
        policy.require_connection_time_enforcer(adapter_is_mock=False, has_enforcing_transport=False)

