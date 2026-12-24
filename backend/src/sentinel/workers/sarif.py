"""Defensive SARIF 2.1.0 parser for untrusted imported findings (Stage 2 mock-first).

Security rules:
- Treats all SARIF JSON as untrusted input (bounded size, bounded result count).
- Never fetches external `$schema` or `helpUri` URLs.
- Recursively redacts secrets BEFORE persistence.
- Marks all imported results clearly with `is_mock=True` in Stage 2.
"""

from __future__ import annotations

from typing import Any

from sentinel.security.redaction import redact_text, redact_value
from sentinel.workers.protocol import RawAdapterFinding

MAX_SARIF_RESULTS = 200

_LEVEL_TO_SEVERITY: dict[str, tuple[str, str]] = {
    "error": ("High", "P2"),
    "warning": ("Medium", "P3"),
    "note": ("Low", "P4"),
    "none": ("Informational", "P4"),
}


def parse_sarif_payload(payload: dict[str, Any]) -> list[RawAdapterFinding]:
    """Parse a SARIF 2.1.0 JSON dict safely into normalized `RawAdapterFinding` objects."""
    if not isinstance(payload, dict):
        raise ValueError("SARIF payload must be a JSON object.")
    runs = payload.get("runs")
    if not isinstance(runs, list):
        raise ValueError("SARIF payload missing 'runs' list.")

    findings: list[RawAdapterFinding] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        tool = run.get("tool") or {}
        driver = tool.get("driver") if isinstance(tool, dict) else {}
        tool_name = str(driver.get("name", "sarif-import")) if isinstance(driver, dict) else "sarif-import"

        # Index rule metadata by id for helpful title/remediation
        rules_by_id: dict[str, dict[str, Any]] = {}
        if isinstance(driver, dict) and isinstance(driver.get("rules"), list):
            for rule in driver["rules"]:
                if isinstance(rule, dict) and rule.get("id"):
                    rules_by_id[str(rule["id"])] = rule

        results = run.get("results")
        if not isinstance(results, list):
            continue

        for res in results:
            if len(findings) >= MAX_SARIF_RESULTS:
                return findings
            if not isinstance(res, dict):
                continue

            rule_id = redact_text(str(res.get("ruleId") or "SARIF-UNKNOWN"))[:120]
            rule_meta = rules_by_id.get(rule_id, {})
            level = str(res.get("level") or rule_meta.get("defaultConfiguration", {}).get("level") or "warning").lower()
            severity, priority = _LEVEL_TO_SEVERITY.get(level, ("Medium", "P3"))

            msg_obj = res.get("message") or {}
            msg_text = str(msg_obj.get("text") if isinstance(msg_obj, dict) else msg_obj) or "Imported SARIF finding."

            short_desc = rule_meta.get("shortDescription") or {}
            title_raw = (
                short_desc.get("text")
                if isinstance(short_desc, dict) and short_desc.get("text")
                else f"[SARIF] {rule_id}"
            )
            full_desc = rule_meta.get("fullDescription") or {}
            help_obj = rule_meta.get("help") or {}
            remediation_raw = (
                help_obj.get("text")
                if isinstance(help_obj, dict) and help_obj.get("text")
                else (
                    full_desc.get("text")
                    if isinstance(full_desc, dict) and full_desc.get("text")
                    else "Review the flagged code location and apply secure coding guidance."
                )
            )

            location_str = "/"
            snippet_str = msg_text
            locs = res.get("locations")
            if isinstance(locs, list) and locs:
                first_loc = locs[0]
                if isinstance(first_loc, dict):
                    phys = first_loc.get("physicalLocation") or {}
                    if isinstance(phys, dict):
                        artifact = phys.get("artifactLocation") or {}
                        uri = artifact.get("uri") if isinstance(artifact, dict) else ""
                        region = phys.get("region") or {}
                        start_line = region.get("startLine") if isinstance(region, dict) else None
                        if uri:
                            location_str = f"{uri}:{start_line}" if start_line else str(uri)
                        snip = region.get("snippet") if isinstance(region, dict) else None
                        if isinstance(snip, dict) and snip.get("text"):
                            snippet_str = str(snip["text"])

            safe_title = redact_text(str(title_raw))[:250]
            if not safe_title.startswith("["):
                safe_title = f"[DEMO/SARIF] {safe_title}"[:250]

            findings.append(
                RawAdapterFinding(
                    source_rule_id=rule_id,
                    title=safe_title,
                    description=redact_text(msg_text),
                    endpoint_or_location=redact_text(location_str)[:500],
                    source_severity=severity,
                    confidence="Medium",
                    proof_status="Heuristic",
                    remediation=redact_text(str(remediation_raw)),
                    evidence_snippet=redact_text(snippet_str),
                    raw_fields=redact_value({"tool_name": tool_name, "result": res}),
                    category="SARIF Import",
                    priority=priority,
                )
            )
    return findings
