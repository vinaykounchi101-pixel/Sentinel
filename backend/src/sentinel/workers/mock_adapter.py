"""Controlled mock scanner adapter for Stage 1/2 testing (ZERO real scanner execution).

Supports deterministic scenarios via `request.options["scenario"]`:
- `standard` / `web_api`: synthetic Web & API security findings
- `code_security`: synthetic source-code SAST findings (incl. redacted secret canary)
- `dependency_security`: synthetic vulnerable-dependency SCA findings
- `sarif_sample`: representative SARIF 2.1.0-normalized mock findings
- `canary_secret`: emits cookie/bearer/API-key/extracted-results leaks to verify pre-persistence redaction
- `fail`: simulates non-zero scanner crash/exit
- `slow`: sleeps in small cancel-responsive steps (for cancellation & timeout tests)
- `oversized`: emits output exceeding `max_output_bytes` (for resource-limit tests)
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from sentinel.workers.protocol import (
    AdapterMetadata,
    JobExecutionRequest,
    JobExecutionResult,
    RawAdapterFinding,
    ScannerAdapter,
)


class MockScannerAdapter(ScannerAdapter):
    """Safe, synthetic adapter — never spawns external scanner binaries."""

    @property
    def metadata(self) -> AdapterMetadata:
        return AdapterMetadata(
            adapter_id="mock",
            adapter_version="2.0.0",
            tool_name="Sentinel Mock Scanner (Synthetic)",
            tool_version="mock-2.0.0",
            is_mock=True,
            capabilities=[
                "mock_web",
                "mock_api",
                "mock_code",
                "mock_dependency",
                "mock_sarif",
                "redaction_canary",
                "lifecycle_test",
            ],
            license_note="First-party Sentinel code (no external binary).",
        )

    def run(
        self,
        request: JobExecutionRequest,
        *,
        cancel_event: threading.Event,
        on_progress: Callable[[int], None],
    ) -> JobExecutionResult:
        scenario = str(request.options.get("scenario", "standard")).lower()
        on_progress(15)

        if scenario == "fail":
            return JobExecutionResult(
                exit_code=1,
                tool_version="mock-2.0.0",
                rules_version="synthetic-v2",
                original_output={
                    "tool": "mock",
                    "scenario": "fail",
                    "error": "Simulated mock scanner failure with secret token=supersecret12345",
                },
                findings=[],
                error_message="Simulated scanner failure (exit_code=1).",
            )

        if scenario == "slow":
            duration = float(request.options.get("duration_seconds", 5.0))
            deadline = time.monotonic() + duration
            step = 0
            while time.monotonic() < deadline:
                if cancel_event.is_set():
                    return JobExecutionResult(
                        exit_code=130,
                        tool_version="mock-2.0.0",
                        rules_version="synthetic-v2",
                        original_output={"tool": "mock", "scenario": "slow", "cancelled": True},
                        findings=[],
                        error_message="Job cancelled.",
                    )
                time.sleep(0.05)
                step += 1
                pct = min(95, 15 + int((step * 0.05 / max(duration, 0.1)) * 80))
                on_progress(pct)
            on_progress(100)
            return JobExecutionResult(
                exit_code=0,
                tool_version="mock-2.0.0",
                rules_version="synthetic-v2",
                original_output={"tool": "mock", "scenario": "slow", "completed": True},
                findings=[],
            )

        if scenario == "oversized":
            huge = "A" * (request.max_output_bytes + 4096)
            return JobExecutionResult(
                exit_code=0,
                tool_version="mock-2.0.0",
                rules_version="synthetic-v2",
                original_output={"tool": "mock", "scenario": "oversized", "blob": huge},
                findings=[],
            )

        on_progress(55)
        if cancel_event.is_set():
            return JobExecutionResult(
                exit_code=130,
                tool_version="mock-2.0.0",
                rules_version="synthetic-v2",
                original_output={"tool": "mock", "cancelled": True},
                findings=[],
                error_message="Job cancelled.",
            )

        canary_cookie = "session_id=SENTINEL_CANARY_COOKIE_999"
        canary_bearer = "Bearer SENTINEL_CANARY_BEARER_888"
        canary_api_key = "sk-SENTINELCANARYKEY777666555"

        if scenario == "code_security":
            findings = [
                RawAdapterFinding(
                    source_rule_id="MOCK-CODE-SQLI-001",
                    title="[DEMO/CODE] String-Formatted SQL Query Pattern",
                    description=(
                        "Synthetic SAST observation illustrating unsafe SQL concatenation. "
                        "Not produced by Semgrep or any real analyzer."
                    ),
                    endpoint_or_location="src/app/repository.py:42",
                    source_severity="High",
                    confidence="High",
                    proof_status="Heuristic",
                    remediation="Use parameterized SQLAlchemy queries or bound parameters.",
                    evidence_snippet='cursor.execute(f"SELECT * FROM users WHERE name = \'{user_input}\'")',
                    raw_fields={"file": "src/app/repository.py", "line": 42, "rule": "mock-sqli"},
                    category="Code",
                    priority="P2",
                ),
                RawAdapterFinding(
                    source_rule_id="MOCK-CODE-EVAL-002",
                    title="[DEMO/CODE] Dynamic Code Evaluation (eval)",
                    description="Synthetic code-security finding for unsafe eval() usage.",
                    endpoint_or_location="src/app/expr.py:19",
                    source_severity="Critical",
                    confidence="High",
                    proof_status="Heuristic",
                    remediation="Replace eval() with a safe parser (e.g. ast.literal_eval or allowlist).",
                    evidence_snippet="result = eval(untrusted_expression)",
                    raw_fields={"file": "src/app/expr.py", "line": 19, "api_key": canary_api_key},
                    category="Code",
                    priority="P1",
                ),
            ]
        elif scenario == "dependency_security":
            findings = [
                RawAdapterFinding(
                    source_rule_id="MOCK-DEP-2026-0001",
                    title="[DEMO/DEP] Example Vulnerable Package (mock-urllib 1.2.3)",
                    description=(
                        "Synthetic SCA advisory demonstrating dependency vulnerability triage. "
                        "No real package scanner (Trivy/OSV) was executed."
                    ),
                    endpoint_or_location="requirements.txt:14 (mock-urllib==1.2.3)",
                    source_severity="High",
                    confidence="High",
                    proof_status="Heuristic",
                    remediation="Upgrade mock-urllib to >= 1.2.9 (synthetic recommendation).",
                    evidence_snippet="installed: mock-urllib==1.2.3 | fixed_version: 1.2.9",
                    raw_fields={"package": "mock-urllib", "installed": "1.2.3", "fixed": "1.2.9"},
                    category="Dependency",
                    priority="P2",
                ),
                RawAdapterFinding(
                    source_rule_id="MOCK-DEP-2026-0002",
                    title="[DEMO/DEP] Outdated Transitive Parser (mock-yaml 0.4.0)",
                    description="Synthetic transitive dependency observation for Stage 2 reporting.",
                    endpoint_or_location="apps/web/package-lock.json (mock-yaml@0.4.0)",
                    source_severity="Medium",
                    confidence="Medium",
                    proof_status="Informational",
                    remediation="Upgrade mock-yaml to >= 0.5.0 and regenerate lockfile.",
                    evidence_snippet="installed: mock-yaml@0.4.0 | fixed_version: 0.5.0",
                    raw_fields={"package": "mock-yaml", "installed": "0.4.0", "fixed": "0.5.0"},
                    category="Dependency",
                    priority="P3",
                ),
            ]
        elif scenario == "sarif_sample":
            findings = [
                RawAdapterFinding(
                    source_rule_id="MOCK-SARIF-001",
                    title="[DEMO/SARIF] Unsafe HTML Sink Observation",
                    description="Synthetic SARIF 2.1.0 normalized finding demonstrating safe escaping.",
                    endpoint_or_location="apps/web/src/components/Viewer.tsx:28",
                    source_severity="High",
                    confidence="Medium",
                    proof_status="Heuristic",
                    remediation="Avoid raw HTML injection; escape untrusted text before rendering.",
                    evidence_snippet="Sample payload neutralized: <script>alert(1)</script>",
                    raw_fields={"sarif_version": "2.1.0", "level": "error"},
                    category="SARIF Import",
                    priority="P2",
                ),
            ]
        else:
            findings = [
                RawAdapterFinding(
                    source_rule_id="MOCK-HDR-001",
                    title="[DEMO] Missing Content-Security-Policy Header",
                    description=(
                        "Synthetic test finding demonstrating normalized findings and deduplication. "
                        "Not a real scan result."
                    ),
                    endpoint_or_location="/",
                    source_severity="Medium",
                    confidence="High",
                    proof_status="Heuristic",
                    remediation="Add a strict Content-Security-Policy response header.",
                    evidence_snippet=f"Response header sample: Set-Cookie: {canary_cookie}",
                    raw_fields={
                        "response": f"HTTP/1.1 200 OK\r\nSet-Cookie: {canary_cookie}\r\nAuthorization: {canary_bearer}",
                        "extracted-results": [canary_cookie, f"api_key={canary_api_key}"],
                    },
                    category="Web & API",
                    priority="P3",
                ),
                RawAdapterFinding(
                    source_rule_id="MOCK-HDR-002",
                    title="[DEMO] Permissive CORS Header Observation",
                    description="Synthetic test finding for Stage 1/2 dashboard & CLI parity.",
                    endpoint_or_location="/api/status",
                    source_severity="Low",
                    confidence="Medium",
                    proof_status="Informational",
                    remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                    evidence_snippet="Access-Control-Allow-Origin: *",
                    raw_fields={"header": "Access-Control-Allow-Origin: *"},
                    category="Web & API",
                    priority="P4",
                ),
            ]

            if scenario == "canary_secret":
                findings.append(
                    RawAdapterFinding(
                        source_rule_id="MOCK-SEC-999",
                        title="[DEMO] Redaction Canary Finding",
                        description=f"Contains canary Bearer token: {canary_bearer}",
                        endpoint_or_location="/login",
                        source_severity="High",
                        confidence="Verified",
                        proof_status="Heuristic",
                        remediation="Ensure secrets are redacted before persistence.",
                        evidence_snippet=f"Authorization: {canary_bearer} | api_key={canary_api_key}",
                        raw_fields={
                            "request": f"GET /login HTTP/1.1\r\nCookie: {canary_cookie}",
                            "extracted-results": [
                                canary_cookie,
                                f"Authorization: {canary_bearer}",
                                f"token={canary_api_key}",
                            ],
                        },
                        category="Web & API",
                        priority="P2",
                    )
                )

        on_progress(90)
        original_output: dict[str, Any] = {
            "tool": "mock",
            "tool_version": "mock-2.0.0",
            "target": request.target,
            "scenario": scenario,
            "is_mock": True,
            "results": [
                {
                    "rule_id": f.source_rule_id,
                    "title": f.title,
                    "severity": f.source_severity,
                    "category": f.category,
                    "priority": f.priority,
                    "endpoint": f.endpoint_or_location,
                    "extracted-results": f.raw_fields.get("extracted-results", []),
                    "raw_fields": f.raw_fields,
                }
                for f in findings
            ],
        }
        return JobExecutionResult(
            exit_code=0,
            tool_version="mock-2.0.0",
            rules_version="synthetic-v2",
            original_output=original_output,
            findings=findings,
        )
