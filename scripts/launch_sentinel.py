"""Sentinel B1 Local Browser Launcher (ADR-0003).

Requests a single-use CSPRNG launch code from the running local backend via the
B2 DPAPI/user-DACL runtime token (never printed to shared stdout/logs) and
builds/opens the loopback fragment URL: `http://127.0.0.1:3000/#launch=<code>`.
"""

from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path

import httpx

from sentinel.security.local_api import LocalAuthManager


def request_launch_code_via_b2(api_url: str, token_file: Path, port: int) -> str:
    """Ask backend to mint a fresh one-time B1 launch code (authenticated by B2 token)."""
    mgr = LocalAuthManager(
        instance_id="launcher-client",
        port=port,
        token_path=token_file,
        token_file_enabled=True,
    )
    bearer = mgr.read_cli_token_from_file()
    with httpx.Client(
        base_url=api_url.rstrip("/"),
        headers={"Authorization": f"Bearer {bearer}"},
        timeout=10.0,
        trust_env=False,  # Never route local bearer token through HTTP_PROXY
    ) as client:
        resp = client.post("/api/v1/auth/local/issue-launch-code")
        if resp.status_code >= 400:
            raise RuntimeError(
                f"issue-launch-code failed with HTTP {resp.status_code} (response body redacted)."
            )
        return str(resp.json()["launch_code"])


def build_launch_url(web_url: str, code: str) -> str:
    return f"{web_url.rstrip('/')}/#launch={code}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Open Sentinel Web UI using ADR-0003 B1 launch code.")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--web-url", default="http://127.0.0.1:3000")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--token-file",
        type=Path,
        default=Path("data/instances/default-local/runtime.token"),
    )
    parser.add_argument("--no-open", action="store_true", help="Do not launch browser (verify only).")
    args = parser.parse_args()

    code = request_launch_code_via_b2(args.api_url, args.token_file, args.port)
    url = build_launch_url(args.web_url, code)
    if args.no_open:
        print("Launch code issued successfully (redacted from stdout).")
        return 0
    webbrowser.open(url)
    print("Opened Sentinel Web UI in default browser (launch code redacted).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
