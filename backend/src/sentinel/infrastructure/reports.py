"""XSS-safe HTML report renderer for Sentinel Stage 2 reports.

Every dynamic string passes through `html.escape(..., quote=True)` before insertion.
No inline scripts, event handlers, or unescaped user/scanner/SARIF content are emitted.
"""

from __future__ import annotations

import html
from typing import Any


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def render_safe_html_report(report_title: str, content: dict[str, Any]) -> str:
    """Render a standalone, XSS-safe HTML report from redacted `content_json`."""
    summary = content.get("summary") or {}
    project = content.get("project") or {}
    scopes = content.get("scopes") or []
    assets = content.get("assets") or []
    findings = content.get("findings") or []

    sev_counts = summary.get("severity_counts") or {}
    sev_rows = "".join(
        f"<tr><td>{_esc(sev)}</td><td>{_esc(count)}</td></tr>"
        for sev, count in sev_counts.items()
    ) or "<tr><td colspan='2'>No findings</td></tr>"

    scope_rows = "".join(
        f"<tr><td>{_esc(s.get('name'))}</td>"
        f"<td>{_esc(', '.join(s.get('allowed_targets') or []))}</td>"
        f"<td>{_esc('Local Lab' if s.get('allow_private_local_lab') else 'Public Only')}</td></tr>"
        for s in scopes
    ) or "<tr><td colspan='3'>No scopes recorded</td></tr>"

    asset_rows = "".join(
        f"<tr><td>{_esc(a.get('asset_type'))}</td><td>{_esc(a.get('value'))}</td>"
        f"<td>{_esc(a.get('discovery_source'))}</td></tr>"
        for a in assets
    ) or "<tr><td colspan='3'>No assets recorded</td></tr>"

    finding_cards = "".join(
        "<article class='card'>"
        f"<h3>[{_esc(f.get('severity'))} / {_esc(f.get('priority'))}] {_esc(f.get('title'))}</h3>"
        f"<p class='meta'>Category: {_esc(f.get('category'))} | Status: {_esc(f.get('status'))} | "
        f"Rule: {_esc(f.get('source_rule_id'))} | Location: {_esc(f.get('endpoint_or_location'))} | "
        f"Seen: {_esc(f.get('occurrence_count'))}x</p>"
        f"<p><strong>Description:</strong> {_esc(f.get('description'))}</p>"
        f"<p><strong>Remediation:</strong> {_esc(f.get('remediation'))}</p>"
        f"<pre>{_esc(f.get('evidence_snippet'))}</pre>"
        "</article>"
        for f in findings
    ) or "<p>No findings matched this report.</p>"

    return (
        "<!doctype html>"
        "<html lang='en'>"
        "<head>"
        "<meta charset='utf-8'>"
        "<meta name='referrer' content='no-referrer'>"
        f"<title>{_esc(report_title)} — Sentinel Mock Report</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e5e7eb;margin:0;padding:24px;line-height:1.5}"
        "h1,h2,h3{color:#f9fafb;margin:0 0 8px}"
        ".banner{background:#451a03;border:1px solid #92400e;color:#fde68a;padding:12px 16px;border-radius:8px;margin-bottom:20px;font-size:13px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:20px}"
        ".box{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:12px}"
        "table{width:100%;border-collapse:collapse;margin-bottom:20px;font-size:13px}"
        "th,td{border:1px solid #1f2937;padding:8px;text-align:left;vertical-align:top}"
        "th{background:#111827;color:#9ca3af}"
        ".card{background:#111827;border:1px solid #1f2937;border-radius:8px;padding:14px;margin-bottom:12px}"
        ".meta{color:#9ca3af;font-size:12px;margin-bottom:8px}"
        "pre{background:#030712;border:1px solid #1f2937;border-radius:6px;padding:10px;overflow-x:auto;font-size:12px;color:#6ee7b7;white-space:pre-wrap;word-break:break-word}"
        "</style>"
        "</head>"
        "<body>"
        f"<h1>{_esc(report_title)}</h1>"
        f"<p class='meta'>Project: {_esc(project.get('name'))} | Generated: {_esc(summary.get('generated_at'))} | Tool: {_esc(summary.get('tool_version'))}</p>"
        "<div class='banner'><strong>DEMO / MOCK DATA:</strong> "
        f"{_esc(summary.get('isolation_disclosure'))} "
        f"{_esc(summary.get('evidence_policy'))}</div>"
        "<div class='grid'>"
        f"<div class='box'><strong>Total Findings</strong><div>{_esc(summary.get('total_findings', 0))}</div></div>"
        f"<div class='box'><strong>Assets</strong><div>{_esc(len(assets))}</div></div>"
        f"<div class='box'><strong>Scopes</strong><div>{_esc(len(scopes))}</div></div>"
        f"<div class='box'><strong>Mock Only</strong><div>{_esc(summary.get('is_mock_data', True))}</div></div>"
        "</div>"
        "<h2>Severity Summary</h2><table><thead><tr><th>Severity</th><th>Count</th></tr></thead>"
        f"<tbody>{sev_rows}</tbody></table>"
        "<h2>Authorized Scopes</h2><table><thead><tr><th>Name</th><th>Allowed Targets</th><th>Profile</th></tr></thead>"
        f"<tbody>{scope_rows}</tbody></table>"
        "<h2>Assets</h2><table><thead><tr><th>Type</th><th>Value</th><th>Source</th></tr></thead>"
        f"<tbody>{asset_rows}</tbody></table>"
        f"<h2>Findings ({_esc(len(findings))})</h2>{finding_cards}"
        "</body></html>"
    )
