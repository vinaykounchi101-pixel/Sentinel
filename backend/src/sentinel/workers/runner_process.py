"""Standalone supervised worker subprocess entrypoint (Stage 1 mock adapters ONLY).

Invoked by `WorkerSupervisor` via safe argument array (`shell=False`, `close_fds=True`,
minimal explicit environment, per-job `cwd`). Communicates using bounded JSON lines
on stdout:
- `{"type": "progress", "value": <int>}`
- `{"type": "child_pid", "pid": <int>}` (synthetic lifecycle test helper)
- `{"type": "result", "payload": {...}}`

Never executes real external scanner binaries (`allow_real_scanners=false`).
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from sentinel.workers.mock_adapter import MockScannerAdapter
from sentinel.workers.protocol import JobExecutionRequest


def _emit(event: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(event, default=str) + "\n")
    sys.stdout.flush()


def _watch_cancel_file(cancel_file: Path | None, cancel_event: threading.Event, stop_event: threading.Event) -> None:
    if cancel_file is None:
        return
    while not stop_event.is_set():
        if cancel_file.exists():
            cancel_event.set()
            return
        stop_event.wait(0.05)


def _run_synthetic_scenario(
    scenario: str,
    req: JobExecutionRequest,
    cancel_event: threading.Event,
    on_progress,
) -> dict[str, Any] | None:
    """Handle process-supervision synthetic scenarios not covered by basic MockScannerAdapter."""
    if scenario == "ignore_cancel":
        # Deliberately ignores cancel_event and sleeps longer than typical timeout
        duration = float(req.options.get("duration_seconds", 30.0))
        on_progress(20)
        time.sleep(duration)
        return {
            "exit_code": 0,
            "tool_version": "mock-1.0.0",
            "rules_version": "synthetic-v1",
            "original_output": {"tool": "mock", "scenario": "ignore_cancel", "completed": True},
            "findings": [],
            "error_message": None,
        }

    if scenario == "spawn_child":
        duration = float(req.options.get("duration_seconds", 30.0))
        on_progress(25)
        child_marker = Path(os.getcwd()) / "child_pid.txt"
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                f"import time, pathlib; pathlib.Path({str(child_marker)!r}).write_text(str(__import__('os').getpid())); time.sleep({duration!r})",
            ],
            shell=False,
            close_fds=True,
            cwd=os.getcwd(),
        )
        _emit({"type": "child_pid", "pid": child.pid})
        # Wait cooperatively unless cancelled (in which case Job Object / tree kill must reap child too)
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            if cancel_event.is_set() and not req.options.get("ignore_cancel", False):
                child.terminate()
                try:
                    child.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=1.0)
                return {
                    "exit_code": 130,
                    "tool_version": "mock-1.0.0",
                    "rules_version": "synthetic-v1",
                    "original_output": {"tool": "mock", "scenario": "spawn_child", "cancelled": True},
                    "findings": [],
                    "error_message": "Job cancelled.",
                }
            if child.poll() is not None:
                break
            time.sleep(0.05)
        return {
            "exit_code": 0,
            "tool_version": "mock-1.0.0",
            "rules_version": "synthetic-v1",
            "original_output": {"tool": "mock", "scenario": "spawn_child", "child_pid": child.pid},
            "findings": [],
            "error_message": None,
        }

    if scenario == "crash":
        os._exit(42)

    return None


def main() -> int:
    raw_req = sys.stdin.read()
    if not raw_req:
        sys.stderr.write("Missing worker request payload on stdin.\n")
        return 2

    data = json.loads(raw_req)
    adapter_id = str(data.get("adapter_id", ""))
    if adapter_id != "mock":
        sys.stderr.write(f"Forbidden non-mock adapter in Stage 1: {adapter_id!r}\n")
        return 3

    cancel_file_raw = data.get("cancel_file")
    cancel_file = Path(cancel_file_raw) if cancel_file_raw else None
    cancel_event = threading.Event()
    stop_event = threading.Event()

    watcher = threading.Thread(
        target=_watch_cancel_file,
        args=(cancel_file, cancel_event, stop_event),
        daemon=True,
    )
    watcher.start()

    try:
        req = JobExecutionRequest(
            job_id=str(data["job_id"]),
            project_id=str(data["project_id"]),
            target=str(data["target"]),
            options=dict(data.get("options") or {}),
            max_output_bytes=int(data.get("max_output_bytes", 2_097_152)),
            timeout_seconds=int(data.get("timeout_seconds", 60)),
        )
        scenario = str(req.options.get("scenario", "standard")).lower()

        def on_progress(pct: int) -> None:
            _emit({"type": "progress", "value": int(pct)})

        synthetic = _run_synthetic_scenario(scenario, req, cancel_event, on_progress)
        if synthetic is not None:
            _emit({"type": "result", "payload": synthetic})
            return 0

        adapter = MockScannerAdapter()
        res = adapter.run(req, cancel_event=cancel_event, on_progress=on_progress)
        payload = {
            "exit_code": res.exit_code,
            "tool_version": res.tool_version,
            "rules_version": res.rules_version,
            "original_output": res.original_output,
            "findings": [dataclasses.asdict(f) for f in res.findings],
            "error_message": res.error_message,
        }
        _emit({"type": "result", "payload": payload})
        return 0
    except BaseException as exc:  # noqa: BLE001
        sys.stderr.write(f"{type(exc).__name__}: {exc}\n")
        sys.stderr.flush()
        return 1
    finally:
        stop_event.set()
        watcher.join(timeout=0.5)


if __name__ == "__main__":
    raise SystemExit(main())
