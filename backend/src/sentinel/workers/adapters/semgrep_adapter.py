"""Semgrep Community Edition adapter (Stage 3 — gated behind Stage 3 security gates)."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from typing import Any

from sentinel.security.redaction import redact_text, redact_value
from sentinel.workers.protocol import (
    AdapterMetadata,
    JobExecutionRequest,
    JobExecutionResult,
    RawAdapterFinding,
    ScannerAdapter,
)

_SEV_MAP = {
    "error": ("High", "P2"),
    "warning": ("Medium", "P3"),
    "info": ("Low", "P4"),
}


class SemgrepAdapter(ScannerAdapter):
    """Local-repository Semgrep CE adapter (no metrics, no cloud sync)."""

    @property
    def metadata(self) -> AdapterMetadata:
        return AdapterMetadata(
            adapter_id="semgrep",
            adapter_version="0.1.0-stage3",
            tool_name="Semgrep CE (Gated)",
            tool_version="unverified",
            is_mock=False,
            capabilities=["code_security", "local_repo_only", "json_ingest"],
            license_note="LGPL-2.1 (Semgrep CE) — review rule-pack licenses separately.",
        )

    @staticmethod
    def build_safe_argv(*, repo_dir: str, config_path: str, timeout_seconds: int = 30) -> list[str]:
        return [
            "semgrep",
            "scan",
            "--json",
            "--metrics=off",
            "--no-git-ignore",
            "--timeout", str(max(5, min(timeout_seconds, 120))),
            "--config", config_path,
            repo_dir,
        ]

    @staticmethod
    def parse_json_output(raw_text: str, *, max_findings: int = 200) -> list[RawAdapterFinding]:
        payload = json.loads(raw_text)
        if not isinstance(payload, dict):
            raise ValueError("Semgrep JSON payload must be an object.")
        findings: list[RawAdapterFinding] = []
        for res in payload.get("results") or []:
            if len(findings) >= max_findings:
                break
            if not isinstance(res, dict):
                continue
            extra = res.get("extra") if isinstance(res.get("extra"), dict) else {}
            rule_id = redact_text(str(res.get("check_id") or "semgrep-unknown"))[:120]
            sev, prio = _SEV_MAP.get(str(extra.get("severity") or "warning").lower(), ("Medium", "P3"))
            path = str(res.get("path") or "")
            start = res.get("start") if isinstance(res.get("start"), dict) else {}
            line = start.get("line")
            loc = f"{path}:{line}" if line else path
            findings.append(
                RawAdapterFinding(
                    source_rule_id=rule_id,
                    title=redact_text(rule_id)[:250],
                    description=redact_text(str(extra.get("message") or "")),
                    endpoint_or_location=redact_text(loc)[:500],
                    source_severity=sev,
                    confidence="Medium",
                    proof_status="Heuristic",
                    remediation="Review flagged source location and apply secure coding guidance.",
                    evidence_snippet=redact_text(str(extra.get("lines") or "")),
                    raw_fields=redact_value(res),
                    category="Code",
                    priority=prio,
                )
            )
        return findings

    def run(
        self,
        request: JobExecutionRequest,
        *,
        cancel_event: threading.Event,
        on_progress: Callable[[int], None],
    ) -> JobExecutionResult:
        raise PermissionError(
            "Real Semgrep execution is gated until all mandatory Stage 3 security gates pass "
            "(never executes directly under same-user Windows SID)."
        )
