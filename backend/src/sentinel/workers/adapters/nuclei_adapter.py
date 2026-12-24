"""Nuclei adapter (Stage 3 — integration groundwork, gated behind Stage 3 security gates)."""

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
    "info": ("Informational", "P4"),
}


class NucleiAdapter(ScannerAdapter):
    """Safe passive-first Nuclei adapter using bounded JSONL parsing."""

    @property
    def metadata(self) -> AdapterMetadata:
        return AdapterMetadata(
            adapter_id="nuclei",
            adapter_version="0.1.0-stage3",
            tool_name="Nuclei (Gated)",
            tool_version="unverified",
            is_mock=False,
            capabilities=["web_api", "template_passive", "jsonl_ingest"],
            license_note="MIT (ProjectDiscovery) — template set licenses require separate review.",
        )

    @staticmethod
    def build_safe_argv(
        *,
        target: str,
        proxy_url: str,
        templates_dir: str,
        rate_limit: int = 10,
        concurrency: int = 2,
        timeout_seconds: int = 30,
    ) -> list[str]:
        """Build safe Nuclei argument array (`shell=False`, no intrusive templates)."""
        return [
            "nuclei",
            "-u", target,
            "-t", templates_dir,
            "-jsonl",
            "-silent",
            "-no-color",
            "-no-interactsh",
            "-disable-update-check",
            "-exclude-tags", "dos,intrusive,fuzz,bruteforce",
            "-rate-limit", str(max(1, min(rate_limit, 25))),
            "-concurrency", str(max(1, min(concurrency, 5))),
            "-timeout", str(max(5, min(timeout_seconds, 120))),
            "-proxy", proxy_url,
        ]

    @staticmethod
    def parse_jsonl_output(raw_text: str, *, max_findings: int = 200) -> list[RawAdapterFinding]:
        findings: list[RawAdapterFinding] = []
        for line in raw_text.splitlines():
            if len(findings) >= max_findings:
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item: dict[str, Any] = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            info = item.get("info") if isinstance(item.get("info"), dict) else {}
            rule_id = redact_text(str(item.get("template-id") or "nuclei-unknown"))[:120]
            sev, prio = _SEV_MAP.get(str(info.get("severity") or "info").lower(), ("Informational", "P4"))
            matched = redact_text(str(item.get("matched-at") or item.get("host") or "/"))[:500]
            extracted = item.get("extracted-results")
            snippet = redact_text(json.dumps(extracted) if extracted else str(item.get("matcher-name") or matched))
            findings.append(
                RawAdapterFinding(
                    source_rule_id=rule_id,
                    title=redact_text(str(info.get("name") or rule_id))[:250],
                    description=redact_text(str(info.get("description") or "")),
                    endpoint_or_location=matched,
                    source_severity=sev,
                    confidence="Medium",
                    proof_status="Heuristic",
                    remediation=redact_text(str(info.get("remediation") or "Review finding and harden target configuration.")),
                    evidence_snippet=snippet,
                    raw_fields=redact_value(item),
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
            "Real Nuclei execution is gated until all mandatory Stage 3 security gates "
            "(WSL2 worker isolation, egress enforcement, binary integrity) pass."
        )
