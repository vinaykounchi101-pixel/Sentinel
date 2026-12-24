"""Sentinel Stage 1 — Live Application, Browser (Playwright), B1/B2 Bootstrap & CLI Verification.

Starts the actual FastAPI backend and Next.js production frontend as SEPARATE processes
against an isolated temp database/artifacts directory, exercises all 10 live user flows
plus B1/B2 security checks, saves screenshots to `docs/stage-1/evidence/`, and cleanly
stops both servers.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
WEB_DIR = ROOT / "apps" / "web"
EVIDENCE_DIR = ROOT / "docs" / "stage-1" / "evidence"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

VENV_PY = BACKEND_DIR / ".venv" / "Scripts" / "python.exe"
API_URL = "http://127.0.0.1:8000"
WEB_URL = "http://127.0.0.1:3000"
API_PORT = 8000
WEB_PORT = 3000


def _wait_backend_ready(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=2.0, trust_env=False)
            if r.status_code == 200:
                data = r.json()
                if data.get("status") == "ok" and data.get("allow_real_scanners") is False:
                    return
        except Exception:
            pass
        time.sleep(0.3)
    raise TimeoutError(f"Sentinel backend at {url} did not return valid ready response within {timeout}s")


def _wait_frontend_ready(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=2.0, trust_env=False)
            if r.status_code == 200 and "Sentinel" in r.text:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise TimeoutError(f"Sentinel frontend at {url} did not serve expected UI within {timeout}s")


def main() -> int:
    results: dict[str, object] = {
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "checks": {},
        "screenshots": [],
        "processes": {},
        "error": None,
    }
    backend_proc: subprocess.Popen[str] | None = None
    frontend_proc: subprocess.Popen[str] | None = None

    with tempfile.TemporaryDirectory(prefix="sentinel_live_e2e_", ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        data_dir = tmp_path / "data"
        art_dir = tmp_path / "artifacts"
        db_path = data_dir / "database" / "sentinel_live.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        token_file = data_dir / "instances" / "default-local" / "runtime.token"

        backend_env = {
            **os.environ,
            "PYTHONPATH": f"{BACKEND_DIR / 'src'};{ROOT / 'apps' / 'cli' / 'src'}",
            "SENTINEL_ENV": "local",
            "SENTINEL_INSTANCE_ID": "default-local",
            "SENTINEL_HOST": "127.0.0.1",
            "SENTINEL_PORT": str(API_PORT),
            "SENTINEL_DATA_DIR": str(data_dir),
            "SENTINEL_ARTIFACTS_DIR": str(art_dir),
            "SENTINEL_DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
            "SENTINEL_ALLOWED_ORIGINS": f"http://127.0.0.1:{WEB_PORT},http://localhost:{WEB_PORT}",
        }
        frontend_env = {
            **os.environ,
            "NEXT_PUBLIC_SENTINEL_API_URL": API_URL,
        }

        backend_log_file = (tmp_path / "backend.log").open("w", encoding="utf-8")
        frontend_log_file = (tmp_path / "frontend.log").open("w", encoding="utf-8")
        try:
            popen_extra = (
                {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
                if sys.platform == "win32"
                else {"start_new_session": True}
            )
            backend_proc = subprocess.Popen(
                [
                    str(VENV_PY),
                    "-m",
                    "uvicorn",
                    "sentinel.main:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(API_PORT),
                ],
                cwd=str(BACKEND_DIR),
                env=backend_env,
                stdout=backend_log_file,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                **popen_extra,
            )
            frontend_proc = subprocess.Popen(
                ["npm.cmd", "run", "start", "--", "-H", "127.0.0.1", "-p", str(WEB_PORT)],
                cwd=str(WEB_DIR),
                env=frontend_env,
                stdout=frontend_log_file,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                **popen_extra,
            )

            _wait_backend_ready(f"{API_URL}/health", timeout=30.0)
            _wait_frontend_ready(f"{WEB_URL}/", timeout=30.0)
            results["checks"]["servers_started"] = "PASS"

            # Mint one-time B1 launch code using live B2 launcher flow
            sys.path.insert(0, str(BACKEND_DIR / "src"))
            sys.path.insert(0, str(ROOT / "scripts"))
            from launch_sentinel import request_launch_code_via_b2

            # Wait for B2 runtime token file created during lifespan startup
            deadline = time.monotonic() + 10.0
            while not token_file.exists() and time.monotonic() < deadline:
                time.sleep(0.1)
            if not token_file.exists():
                b_out = ""
                if backend_proc and backend_proc.poll() is not None:
                    b_out = backend_proc.stdout.read() if backend_proc.stdout else ""
                else:
                    # Also check if Settings fell back to backend/data/
                    fallback = BACKEND_DIR / "data" / "instances" / "default-local" / "runtime.token"
                    b_out = f"poll={backend_proc.poll() if backend_proc else None}, fallback_exists={fallback.exists()}"
                raise RuntimeError(f"Backend started without writing {token_file}. Info: {b_out}")

            launch_code = request_launch_code_via_b2(API_URL, token_file, API_PORT)
            results["checks"]["b2_launcher_issued_code"] = "PASS"

            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, channel="chrome")
                context = browser.new_context(viewport={"width": 1280, "height": 800})
                page = context.new_page()
                page.on("pageerror", lambda e: print("PAGEERROR:", e, flush=True))
                page.on("console", lambda m: print("CONSOLE:", m.type, m.text, flush=True) if m.type == "error" else None)
                page.on("response", lambda r: print("HTTP:", r.status, r.request.method, r.url, flush=True) if "/api/" in r.url or r.status >= 400 else None)
                page.on("requestfailed", lambda req: print("REQ_FAIL:", req.method, req.url, req.failure, flush=True))

                # 1. Open UI with `#launch=<code>` fragment
                page.goto(f"{WEB_URL}/#launch={launch_code}", wait_until="networkidle")
                page.wait_for_selector("text=projects", timeout=10000)
                results["checks"]["01_dashboard_loads_live"] = "PASS"

                # Verify URL fragment cleared & zero sensitive credentials in localStorage/sessionStorage
                current_hash = page.evaluate("() => window.location.hash")
                ls_len = page.evaluate("() => window.localStorage.length")
                ss_len = page.evaluate("() => window.sessionStorage.length")
                results["checks"]["b1_fragment_cleared"] = "PASS" if current_hash == "" else f"FAIL ({current_hash})"
                results["checks"]["b1_no_localstorage_creds"] = "PASS" if ls_len == 0 and ss_len == 0 else f"FAIL (ls={ls_len}, ss={ss_len})"

                s1 = EVIDENCE_DIR / "01_dashboard_live.png"
                page.screenshot(path=str(s1), full_page=True)
                results["screenshots"].append(str(s1.relative_to(ROOT)))

                # 2. Project creation & listing
                page.get_by_role("button", name="Projects").click()
                page.get_by_placeholder("Project name").fill("Live E2E Project")
                page.get_by_placeholder("Description").fill("Playwright Stage 1 verification")
                page.get_by_role("button", name="Create Project").click()
                page.wait_for_selector("text=Live E2E Project", timeout=10000)
                results["checks"]["02_project_create_list"] = "PASS"

                s2 = EVIDENCE_DIR / "02_projects.png"
                page.screenshot(path=str(s2), full_page=True)
                results["screenshots"].append(str(s2.relative_to(ROOT)))

                # 3. Asset creation & listing
                page.get_by_role("button", name="Assets").click()
                page.get_by_role("button", name="Add Asset").click()
                page.get_by_text("Asset registered.").wait_for(timeout=10000)
                results["checks"]["03_asset_create_list"] = "PASS"

                # 4 & 5. Mock scan submission via Web UI (canary_secret)
                page.get_by_role("button", name="Scans").click()
                page.select_option("select", "canary_secret")
                page.get_by_role("button", name="Run Mock Scan").click()
                page.wait_for_selector("text=Mock scan job", timeout=15000)
                page.get_by_text("DEMO/MOCK").first.wait_for(timeout=15000)
                page.get_by_text("Via: web", exact=False).first.wait_for(timeout=15000)
                page.get_by_text("Succeeded", exact=False).first.wait_for(timeout=15000)
                results["checks"]["04_05_web_mock_scan_and_status"] = "PASS"

                s3 = EVIDENCE_DIR / "03_scans_web.png"
                page.screenshot(path=str(s3), full_page=True)
                results["screenshots"].append(str(s3.relative_to(ROOT)))

                # 6. Findings appear in UI (and zero canary secrets leaked!)
                page.get_by_role("button", name="Findings").click()
                page.wait_for_selector("text=[DEMO] Missing Content-Security-Policy Header", timeout=10000)
                body_text = page.inner_text("body")
                secret_leaked = any(
                    c in body_text
                    for c in ("SENTINEL_CANARY_COOKIE_999", "SENTINEL_CANARY_BEARER_888", "sk-SENTINELCANARYKEY777666555")
                )
                results["checks"]["06_findings_ui_redacted"] = "PASS" if not secret_leaked else "FAIL (secret leaked)"

                s4 = EVIDENCE_DIR / "04_findings_ui.png"
                page.screenshot(path=str(s4), full_page=True)
                results["screenshots"].append(str(s4.relative_to(ROOT)))

                # 7. CLI connects to running backend & submits mock scan
                cli_env = {
                    **backend_env,
                    "SENTINEL_API_URL": API_URL,
                    "SENTINEL_TOKEN_FILE": str(token_file),
                }
                proj_out = subprocess.check_output(
                    [str(VENV_PY), "-m", "sentinel_cli.cli", "projects"],
                    env=cli_env,
                    text=True,
                    timeout=30,
                )
                projects_json = json.loads(proj_out)
                proj_id = projects_json[0]["id"]

                # Get scope ID via B2 HTTP check
                from sentinel.security.local_api import LocalAuthManager
                mgr = LocalAuthManager(instance_id="e2e", port=API_PORT, token_path=token_file)
                bearer = mgr.read_cli_token_from_file()
                scopes_json = httpx.get(
                    f"{API_URL}/api/v1/scopes?project_id={proj_id}",
                    headers={"Authorization": f"Bearer {bearer}"},
                    timeout=10.0,
                    trust_env=False,
                ).json()
                scope_id = scopes_json[0]["id"]

                cli_scan_out = subprocess.check_output(
                    [
                        str(VENV_PY), "-m", "sentinel_cli.cli", "mock-scan",
                        "--project-id", proj_id,
                        "--scope-id", scope_id,
                        "--target", "http://127.0.0.1:18080/",
                        "--scenario", "standard",
                        "--sync",
                    ],
                    env=cli_env,
                    text=True,
                    timeout=45,
                )
                cli_job = json.loads(cli_scan_out)
                results["checks"]["07_cli_mock_scan"] = "PASS" if cli_job["status"] == "Succeeded" else "FAIL"

                # 9. Web-created job visible through CLI
                jobs_out = subprocess.check_output(
                    [str(VENV_PY), "-m", "sentinel_cli.cli", "jobs"],
                    env=cli_env,
                    text=True,
                    timeout=30,
                )
                all_jobs = json.loads(jobs_out)
                via_set = {j["initiated_via"] for j in all_jobs}
                results["checks"]["09_web_job_visible_in_cli"] = "PASS" if "web" in via_set and "cli" in via_set else f"FAIL ({via_set})"

                # 10. Browser refresh preserves authenticated session & shows CLI-created job!
                page.reload(wait_until="networkidle")
                page.get_by_text("projects", exact=False).first.wait_for(timeout=10000)
                page.get_by_role("button", name="Scans").click()
                page.get_by_text("Via: cli", exact=False).first.wait_for(timeout=10000)
                results["checks"]["08_cli_job_visible_in_ui"] = "PASS"
                results["checks"]["10_browser_refresh_preserves_state"] = "PASS"

                s5 = EVIDENCE_DIR / "05_scans_after_refresh_cli_parity.png"
                page.screenshot(path=str(s5), full_page=True)
                results["screenshots"].append(str(s5.relative_to(ROOT)))

                # Live security checks against running backend
                with httpx.Client(timeout=5.0, trust_env=False) as hc:
                    replay = hc.post(f"{API_URL}/api/v1/auth/local/exchange", json={"code": launch_code})
                    bad_host = hc.get(f"{API_URL}/api/v1/projects", headers={"Host": f"evil.example:{API_PORT}"})
                    bad_origin = hc.post(
                        f"{API_URL}/api/v1/projects",
                        json={"name": "Bad"},
                        headers={"Origin": "https://evil.example", "Authorization": f"Bearer {bearer}"},
                    )
                results["checks"]["live_replay_rejected"] = "PASS" if replay.status_code == 401 else f"FAIL ({replay.status_code})"
                results["checks"]["live_bad_host_rejected"] = "PASS" if bad_host.status_code == 403 else f"FAIL ({bad_host.status_code})"
                results["checks"]["live_bad_origin_rejected"] = "PASS" if bad_origin.status_code == 403 else f"FAIL ({bad_origin.status_code})"

                browser.close()
        except Exception as exc:
            results["error"] = f"{type(exc).__name__}: {exc}"
            results["checks"]["unhandled_e2e_exception"] = f"FAIL ({type(exc).__name__})"
        finally:
            proc_states: dict[str, dict[str, object]] = {}
            for name, proc in (("frontend", frontend_proc), ("backend", backend_proc)):
                if proc is None:
                    proc_states[name] = {
                        "started": False,
                        "returncode": None,
                        "shutdown_mode": "not_started",
                        "state": "not_started",
                    }
                    continue
                if proc.poll() is not None:
                    proc_states[name] = {
                        "started": True,
                        "returncode": proc.returncode,
                        "shutdown_mode": "exited_prior",
                        "state": "exited_gracefully" if proc.returncode == 0 else "exited_nonzero",
                    }
                    continue

                # Attempt graceful shutdown first; record forced termination honestly if needed.
                graceful_ok = False
                try:
                    if sys.platform == "win32":
                        proc.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        proc.send_signal(signal.SIGTERM)
                    proc.wait(timeout=5)
                    graceful_ok = proc.returncode == 0
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    graceful_ok = False

                if graceful_ok:
                    proc_states[name] = {
                        "started": True,
                        "returncode": proc.returncode,
                        "shutdown_mode": "graceful",
                        "state": "exited_gracefully",
                    }
                else:
                    if proc.poll() is None:
                        if sys.platform == "win32":
                            try:
                                subprocess.run(
                                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                    shell=False,
                                    check=False,
                                    timeout=5,
                                )
                            except (subprocess.TimeoutExpired, OSError):
                                pass
                        if proc.poll() is None:
                            try:
                                proc.kill()
                            except OSError:
                                pass
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
                    proc_states[name] = {
                        "started": True,
                        "returncode": proc.returncode,
                        "shutdown_mode": "forced_termination",
                        "state": "force_terminated" if proc.poll() is not None else "termination_unconfirmed",
                    }
            results["processes"] = proc_states
            backend_log_file.close()
            frontend_log_file.close()
            out_json = EVIDENCE_DIR / "live_e2e_results.json"
            out_json.write_text(json.dumps(results, indent=2), encoding="utf-8")
            print(json.dumps(results, indent=2), flush=True)

    failed = [k for k, v in results["checks"].items() if v != "PASS"]
    return 1 if failed or results.get("error") else 0


if __name__ == "__main__":
    raise SystemExit(main())
