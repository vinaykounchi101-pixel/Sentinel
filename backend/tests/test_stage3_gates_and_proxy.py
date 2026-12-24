"""Stage 3 security gates, WSL2 builder, live egress proxy, and adapter tests.

Clearly separates:
- Unit/contract tests (gates, adapter argv/parsers, WSL2 command builder)
- Live loopback network enforcement tests (real TCP HTTP proxy forwarding, blocking,
  redirect interception, DNS rebinding, and proxy-outage fail-closed behavior)

Zero real external scanners are executed.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading

import httpx
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from sentinel.security.egress_proxy import EgressEnforcingProxy, EgressPolicy
from sentinel.security.gates import MANDATORY_GATE_IDS, GateStatus, Stage3GateRegistry
from sentinel.security.scope import ScopeViolationError
from sentinel.workers.adapters.nuclei_adapter import NucleiAdapter
from sentinel.workers.adapters.semgrep_adapter import SemgrepAdapter
from sentinel.workers.adapters.trivy_adapter import TrivyAdapter
from sentinel.workers.adapters.zap_adapter import ZapAdapter
from sentinel.workers.protocol import JobExecutionRequest
from sentinel.workers.wsl_probe import build_wsl_command, probe_wsl2_environment
from sentinel_cli.cli import main as cli_main


def _start_local_target_server() -> tuple[socketserver.TCPServer, int]:
    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args):
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/redir-metadata":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            body = b'{"ok":true,"source":"controlled-local-fixture"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = socketserver.TCPServer(("127.0.0.1", 0), TargetHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


# --- 1. Security Gates ---

def test_stage3_gates_fail_closed_by_default() -> None:
    reg = Stage3GateRegistry()
    # Mock allowed even when real gates fail
    ok_mock, reasons_mock = reg.can_execute_real_scanner(allow_real_scanners_setting=False, adapter_is_mock=True)
    assert ok_mock is True and reasons_mock == []

    # Setting allow_real_scanners=True alone MUST NOT bypass unverified/failed gates
    ok_real, reasons_real = reg.can_execute_real_scanner(allow_real_scanners_setting=True, adapter_is_mock=False)
    assert ok_real is False
    assert any("filesystem_isolation_verified" in r for r in reasons_real)
    assert any("egress_enforcement_verified" in r for r in reasons_real)

    # Passing ALL 9 mandatory gates + allow_real_scanners=True allows execution
    for gid in MANDATORY_GATE_IDS:
        reg.set_gate(gid, GateStatus.PASSED, reason="test-verified")
    ok_all, reasons_all = reg.can_execute_real_scanner(allow_real_scanners_setting=True, adapter_is_mock=False)
    assert ok_all is True and reasons_all == []


# --- 2. WSL2 Probe & Safe Command Builder ---

def test_wsl_command_builder_rejects_root_and_builds_safe_argv() -> None:
    with pytest.raises(ValueError):
        build_wsl_command(distro="Ubuntu", worker_user="root", scanner_argv=["id"])
    with pytest.raises(ValueError):
        build_wsl_command(distro="Ubuntu", worker_user="0", scanner_argv=["id"])
    cmd = build_wsl_command(
        distro="Ubuntu",
        worker_user="sentinel-worker",
        scanner_argv=["trivy", "fs", "--offline-scan", "/work"],
        workdir="/work",
    )
    assert cmd == ["wsl.exe", "-d", "Ubuntu", "-u", "sentinel-worker", "--cd", "/work", "--", "trivy", "fs", "--offline-scan", "/work"]


def test_wsl_probe_runs_safely_without_raising() -> None:
    res = probe_wsl2_environment()
    assert isinstance(res.accessible, bool)
    assert isinstance(res.reason, str)


# --- 3. Connection-Time Egress Proxy (Live Loopback Tests) ---

def test_egress_policy_blocks_private_loopback_ipv6_mapped_metadata_and_ports() -> None:
    pol = EgressPolicy(
        allowed_targets=["https://public.example.com", "http://127.0.0.1/", "http://169.254.169.254/"],
        allowed_ports=frozenset({80, 443}),
        allow_private_local_lab=False,
        dns_resolver=lambda h, _p: ["93.184.216.34"] if h == "public.example.com" else ["10.0.0.5"],
    )
    pinned, _ = pol.authorize_connection(method="GET", target="https://public.example.com/", host="public.example.com", port=443)
    assert pinned == "93.184.216.34"

    for host, port in (
        ("127.0.0.1", 80),
        ("::1", 80),
        ("::ffff:127.0.0.1", 80),
        ("169.254.169.254", 80),
        ("metadata.google.internal", 80),
        ("public.example.com", 22),
    ):
        with pytest.raises(ScopeViolationError):
            pol.authorize_connection(method="GET", target=f"http://{host}:{port}/", host=host, port=port)


def test_egress_policy_catches_dns_rebinding() -> None:
    answers = [["93.184.216.34"], ["169.254.169.254"]]
    idx = [0]

    def flipping_resolver(_h, _p):
        val = answers[min(idx[0], len(answers) - 1)]
        idx[0] += 1
        return val

    pol = EgressPolicy(
        allowed_targets=["http://rebind.example.com/"],
        allow_private_local_lab=False,
        dns_resolver=flipping_resolver,
    )
    ip1, _ = pol.authorize_connection(method="GET", target="http://rebind.example.com/", host="rebind.example.com", port=80)
    assert ip1 == "93.184.216.34"
    with pytest.raises(ScopeViolationError):
        pol.authorize_connection(method="GET", target="http://rebind.example.com/", host="rebind.example.com", port=80)


def test_egress_proxy_live_allow_block_redirect_and_outage() -> None:
    target_srv, target_port = _start_local_target_server()
    try:
        policy = EgressPolicy(
            allowed_targets=[f"http://127.0.0.1:{target_port}/"],
            allowed_ports=frozenset({target_port, 80}),
            allow_private_local_lab=True,
        )
        with EgressEnforcingProxy(policy) as proxy:
            proxy_url = proxy.proxy_url
            with httpx.Client(proxy=proxy_url, trust_env=False, timeout=5.0) as hc:
                # Authorized local-lab request succeeds
                ok = hc.get(f"http://127.0.0.1:{target_port}/ok")
                assert ok.status_code == 200
                assert ok.json()["ok"] is True

                # Metadata destination blocked
                meta = hc.get("http://169.254.169.254/latest/meta-data/")
                assert meta.status_code == 403

                # Redirect from authorized host to cloud metadata blocked by proxy!
                redir = hc.get(f"http://127.0.0.1:{target_port}/redir-metadata", follow_redirects=False)
                assert redir.status_code == 403

            assert any(d.allowed for d in proxy.decisions)
            assert any(not d.allowed for d in proxy.decisions)

        # After proxy stops, proxied requests fail closed
        with pytest.raises(httpx.HTTPError):
            with httpx.Client(proxy=proxy_url, trust_env=False, timeout=1.0) as hc:
                hc.get(f"http://127.0.0.1:{target_port}/ok")
    finally:
        target_srv.shutdown()
        target_srv.server_close()


# --- 4. Scanner Adapters (Gated + Safe Argv + Redacting Parsers) ---

def test_stage3_adapters_fail_closed_and_normalize_safely() -> None:
    req = JobExecutionRequest(
        job_id="j1", project_id="p1", target="http://127.0.0.1:8080/", options={}, max_output_bytes=65536, timeout_seconds=10
    )
    cancel = threading.Event()
    for adapter in (NucleiAdapter(), ZapAdapter(), SemgrepAdapter(), TrivyAdapter()):
        assert adapter.metadata.is_mock is False
        with pytest.raises(PermissionError):
            adapter.run(req, cancel_event=cancel, on_progress=lambda _p: None)

    # Safe argv checks
    n_argv = NucleiAdapter.build_safe_argv(target="https://app.example.com", proxy_url="http://127.0.0.1:9000", templates_dir="/templates")
    assert "-no-interactsh" in n_argv and "-proxy" in n_argv
    z_argv = ZapAdapter.build_safe_argv(target="https://app.example.com", report_path="/tmp/zap.json")
    assert "zap-baseline.py" in z_argv
    s_argv = SemgrepAdapter.build_safe_argv(repo_dir="/repo", config_path="/rules.yml")
    assert "--metrics=off" in s_argv
    t_argv = TrivyAdapter.build_safe_argv(target_dir="/repo", offline=True)
    assert "--offline-scan" in t_argv

    # Parser normalization & secret redaction checks
    n_findings = NucleiAdapter.parse_jsonl_output(
        json.dumps({
            "template-id": "hdr-check",
            "info": {"name": "Missing Header", "severity": "medium"},
            "matched-at": "https://app.example.com/",
            "extracted-results": ["Authorization: Bearer CANARY_NUC_888"],
        })
    )
    assert len(n_findings) == 1 and "CANARY_NUC_888" not in n_findings[0].evidence_snippet

    z_findings = ZapAdapter.parse_json_output(
        json.dumps({"site": [{"alerts": [{"pluginid": "10021", "name": "X-Content-Type-Options Missing", "riskcode": "1", "instances": [{"uri": "/", "evidence": "Set-Cookie: sid=CANARY_ZAP_777"}]}]}]})
    )
    assert len(z_findings) == 1 and "CANARY_ZAP_777" not in z_findings[0].evidence_snippet

    s_findings = SemgrepAdapter.parse_json_output(
        json.dumps({"results": [{"check_id": "py.sqli", "path": "app.py", "start": {"line": 10}, "extra": {"severity": "ERROR", "message": "SQLi", "lines": "token=CANARY_SEM_666"}}]})
    )
    assert len(s_findings) == 1 and "CANARY_SEM_666" not in s_findings[0].evidence_snippet

    t_findings = TrivyAdapter.parse_json_output(
        json.dumps({"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-2026-0001", "PkgName": "pkg", "InstalledVersion": "1.0", "FixedVersion": "1.1", "Severity": "HIGH"}]}]})
    )
    assert len(t_findings) == 1 and t_findings[0].category == "Dependency"


# --- 5. API & CLI Capabilities ---

def test_stage3_gates_and_capabilities_api_and_cli(client: TestClient, cli_headers: dict[str, str]) -> None:
    g = client.get("/api/v1/security/gates", headers=cli_headers)
    assert g.status_code == 200
    g_json = g.json()
    assert g_json["allow_real_scanners"] is False
    assert g_json["can_execute_real_scanners"] is False
    assert len(g_json["gates"]) == 9

    caps = client.get("/api/v1/scanners/capabilities", headers=cli_headers)
    assert caps.status_code == 200
    scanners = {s["adapter_id"]: s for s in caps.json()["scanners"]}
    assert scanners["mock"]["available"] is True
    for real_id in ("nuclei", "zap", "semgrep", "trivy"):
        assert scanners[real_id]["available"] is False
        assert len(scanners[real_id]["unavailable_reasons"]) >= 1

    runner = CliRunner()
    h = runner.invoke(cli_main, ["--help"])
    assert "gates" in h.output and "scanners" in h.output
