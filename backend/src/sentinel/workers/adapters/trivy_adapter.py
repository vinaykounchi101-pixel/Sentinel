"""Trivy local filesystem/dependency adapter (Stage 3 — gated behind Stage 3 security gates)."""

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
    "critical": ("Critical", "P1"),
    "high": ("High", "P2"),
    "medium": ("Medium", "P3"),
    "low": ("Low", "P4"),
    "unknown": ("Informational", "P4"),
}


class TrivyAdapter(ScannerAdapter):
    """Offline/local Trivy filesystem & dependency adapter (remote registry disabled)."""

    @property
    def metadata(self) -> AdapterMetadata:
        return AdapterMetadata(
            adapter_id="trivy",
            adapter_version="0.1.0-stage3",
            tool_name="Trivy Local FS (Gated)",
            tool_version="unverified",
            is_mock=False,
            capabilities=["dependency_security", "filesystem_only", "json_ingest"],
            license_note="Apache-2.0 (Aqua Security Trivy).",
        )

    @staticmethod
    def build_safe_argv(*, target_dir: str, offline: bool = True) -> list[str]:
        cmd = [
            "trivy",
            "fs",
            "--format", "json",
            "--quiet",
            "--scanners", "vuln",
        ]
        if offline:
            cmd.extend(["--offline-scan", "--skip-db-update"])
        cmd.append(target_dir)
        return cmd

    @staticmethod
    def parse_json_output(raw_text: str, *, max_findings: int = 200) -> list[RawAdapterFinding]:
        payload = json.loads(raw_text)
        if not isinstance(payload, dict):
            raise ValueError("Trivy JSON payload must be an object.")
        findings: list[RawAdapterFinding] = []
        for res in payload.get("Results") or []:
            if not isinstance(res, dict):
                continue
            target_file = str(res.get("Target") or "")
            for vuln in res.get("Vulnerabilities") or []:
                if len(findings) >= max_findings:
                    return findings
                if not isinstance(vuln, dict):
                    continue
                vuln_id = redact_text(str(vuln.get("VulnerabilityID") or "TRIVY-UNKNOWN"))[:120]
                pkg = str(vuln.get("PkgName") or "")
                installed = str(vuln.get("InstalledVersion") or "")
                fixed = str(vuln.get("FixedVersion") or "unspecified")
                sev, prio = _SEV_MAP.get(str(vuln.get("Severity") or "unknown").lower(), ("Informational", "P4"))
                findings.append(
                    RawAdapterFinding(
                        source_rule_id=vuln_id,
                        title=redact_text(str(vuln.get("Title") or f"{vuln_id} in {pkg}"))[:250],
                        description=redact_text(str(vuln.get("Description") or "")),
                        endpoint_or_location=redact_text(f"{target_file} ({pkg}=={installed})")[:500],
                        source_severity=sev,
                        confidence="High",
                        proof_status="Heuristic",
                        remediation=redact_text(f"Upgrade {pkg} from {installed} to {fixed}."),
                        evidence_snippet=redact_text(f"{pkg}=={installed} -> fixed: {fixed}"),
                        raw_fields=redact_value(vuln),
                        category="Dependency",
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
            "Real Trivy execution is gated until all mandatory Stage 3 security gates pass."
        )
