"""OWASP ZAP passive-first adapter (Stage 3 — gated behind Stage 3 security gates)."""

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

_RISK_MAP = {
    "3": ("High", "P2"),
    "2": ("Medium", "P3"),
    "1": ("Low", "P4"),
    "0": ("Informational", "P4"),
}


class ZapAdapter(ScannerAdapter):
    """Passive-first OWASP ZAP adapter (active scan disabled by default)."""

    @property
    def metadata(self) -> AdapterMetadata:
        return AdapterMetadata(
            adapter_id="zap",
            adapter_version="0.1.0-stage3",
            tool_name="OWASP ZAP Passive (Gated)",
            tool_version="unverified",
            is_mock=False,
            capabilities=["web_api", "passive_only", "json_ingest"],
            license_note="Apache-2.0 (ZAP) — verify add-on licenses before redistribution.",
        )

    @staticmethod
    def build_safe_argv(*, target: str, report_path: str, max_minutes: int = 5) -> list[str]:
        """Passive-only baseline invocation (never enables active scanning by default)."""
        return [
            "zap-baseline.py",
            "-t", target,
            "-J", report_path,
            "-m", str(max(1, min(max_minutes, 15))),
            "-I",
        ]

    @staticmethod
    def parse_json_output(raw_text: str, *, max_findings: int = 200) -> list[RawAdapterFinding]:
        payload = json.loads(raw_text)
        if not isinstance(payload, dict):
            raise ValueError("ZAP JSON payload must be an object.")
        findings: list[RawAdapterFinding] = []
        for site in payload.get("site") or []:
            if not isinstance(site, dict):
                continue
            for alert in site.get("alerts") or []:
                if len(findings) >= max_findings:
                    return findings
                if not isinstance(alert, dict):
                    continue
                rule_id = redact_text(str(alert.get("pluginid") or "zap-unknown"))[:120]
                sev, prio = _RISK_MAP.get(str(alert.get("riskcode", "0")), ("Informational", "P4"))
                instances = alert.get("instances") or []
                first_uri = instances[0].get("uri", "/") if instances and isinstance(instances[0], dict) else "/"
                findings.append(
                    RawAdapterFinding(
                        source_rule_id=f"ZAP-{rule_id}",
                        title=redact_text(str(alert.get("name") or rule_id))[:250],
                        description=redact_text(str(alert.get("desc") or "")),
                        endpoint_or_location=redact_text(str(first_uri))[:500],
                        source_severity=sev,
                        confidence="Medium",
                        proof_status="Informational" if sev == "Informational" else "Heuristic",
                        remediation=redact_text(str(alert.get("solution") or "Apply recommended HTTP security hardening.")),
                        evidence_snippet=redact_text(str(instances[0].get("evidence", "") if instances else "")),
                        raw_fields=redact_value(alert),
                        category="Web & API",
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
            "Real OWASP ZAP execution is gated until all mandatory Stage 3 security gates pass."
        )
