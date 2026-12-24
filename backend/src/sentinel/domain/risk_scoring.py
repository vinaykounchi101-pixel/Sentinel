"""Transparent, deterministic Sentinel risk scoring engine (Stage 4 + Stage 5 correction).

Model version: `sentinel-risk/v1.1`

Stage 5 Correction — Accepted Risk Semantics:
Accepted Risk is a BUSINESS decision, NOT technical remediation. It does NOT cap or
artificially reduce the underlying technical risk score or band. Instead, `risk_accepted`
is exposed separately as a workflow/business status flag.

Formula (clamped to 0.0..100.0):
  1. base_score = SEVERITY_BASE[severity]
  2. raw = base_score * CONFIDENCE_FACTOR[confidence]
                      * CRITICALITY_FACTOR[asset_criticality]
                      * EXPOSURE_FACTOR[asset_exposure]
                      * EXPLOITABILITY_FACTOR[exploitability]
  3. recurrence_bonus = min(15.0, max(0, occurrence_count - 1) * 3.0)
  4. subtotal = raw + recurrence_bonus
  5. Technical remediation status adjustment:
       - "False Positive" / "Fixed" -> active risk 0.0 (underlying technical_score preserved)
       - "Accepted Risk" -> preserves FULL technical risk score (`risk_accepted=True`)
       - "Open" / "Triaged" / "Reopened" -> full subtotal
  6. final_score = round(clamp(adjusted, 0.0, 100.0), 1)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SCORING_MODEL_VERSION = "sentinel-risk/v1.1"

SEVERITY_BASE: dict[str, float] = {
    "Critical": 90.0,
    "High": 70.0,
    "Medium": 45.0,
    "Low": 20.0,
    "Informational": 5.0,
}

CONFIDENCE_FACTOR: dict[str, float] = {
    "Verified": 1.0,
    "High": 0.95,
    "Medium": 0.80,
    "Low": 0.60,
    "Unknown": 0.70,
}

CRITICALITY_FACTOR: dict[str, float] = {
    "critical": 1.25,
    "high": 1.10,
    "medium": 1.0,
    "low": 0.85,
    "unknown": 1.0,
}

EXPOSURE_FACTOR: dict[str, float] = {
    "internet_facing": 1.20,
    "internal": 1.0,
    "local_only": 0.75,
    "unknown": 1.0,
}

EXPLOITABILITY_FACTOR: dict[str, float] = {
    "known_exploited": 1.25,
    "poc_available": 1.10,
    "theoretical": 0.95,
    "unlikely": 0.80,
    "unknown": 1.0,
}


@dataclass(frozen=True)
class RiskScoreExplanation:
    scoring_version: str
    score: float
    technical_score: float
    band: str
    severity: str
    status: str
    risk_accepted: bool
    formula: str
    factors: list[dict[str, Any]] = field(default_factory=list)
    missing_context: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def score_to_band(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    if score >= 15.0:
        return "Low"
    return "Minimal"


def calculate_finding_risk(
    *,
    severity: str,
    confidence: str = "Medium",
    status: str = "Open",
    occurrence_count: int = 1,
    asset_criticality: str = "unknown",
    asset_exposure: str = "unknown",
    exploitability: str = "unknown",
) -> RiskScoreExplanation:
    """Compute a deterministic, explainable risk score (0.0 - 100.0)."""
    sev_base = SEVERITY_BASE.get(severity, 20.0)
    conf_f = CONFIDENCE_FACTOR.get(confidence, 0.70)
    crit_key = (asset_criticality or "unknown").strip().lower()
    exp_key = (asset_exposure or "unknown").strip().lower()
    expl_key = (exploitability or "unknown").strip().lower()

    crit_f = CRITICALITY_FACTOR.get(crit_key, 1.0)
    exp_f = EXPOSURE_FACTOR.get(exp_key, 1.0)
    expl_f = EXPLOITABILITY_FACTOR.get(expl_key, 1.0)

    missing: list[str] = []
    if crit_key == "unknown":
        missing.append("asset_criticality")
    if exp_key == "unknown":
        missing.append("asset_exposure")
    if expl_key == "unknown":
        missing.append("exploitability")
    if confidence == "Unknown":
        missing.append("confidence")

    raw = sev_base * conf_f * crit_f * exp_f * expl_f
    extra_occ = max(0, int(occurrence_count) - 1)
    recurrence_bonus = min(15.0, extra_occ * 3.0)
    technical_score = round(max(0.0, min(100.0, raw + recurrence_bonus)), 1)

    risk_accepted = status == "Accepted Risk"
    if status in {"False Positive", "Fixed"}:
        active_score = 0.0
        status_note = f"Status '{status}' sets active risk to 0.0 (underlying technical_score={technical_score})"
    elif risk_accepted:
        # Accepted Risk is a business decision, NOT technical remediation.
        active_score = technical_score
        status_note = (
            "Status 'Accepted Risk' is a business decision; technical risk score "
            f"({technical_score}) is preserved unmodified."
        )
    else:
        active_score = technical_score
        status_note = f"Status '{status}' retains full calculated risk"

    factors = [
        {"name": "severity_base", "value": severity, "impact": sev_base},
        {"name": "confidence", "value": confidence, "multiplier": conf_f},
        {"name": "asset_criticality", "value": crit_key, "multiplier": crit_f},
        {"name": "asset_exposure", "value": exp_key, "multiplier": exp_f},
        {"name": "exploitability", "value": expl_key, "multiplier": expl_f},
        {"name": "recurrence", "value": int(occurrence_count), "bonus": recurrence_bonus},
        {"name": "status_adjustment", "value": status, "note": status_note, "risk_accepted": risk_accepted},
    ]
    return RiskScoreExplanation(
        scoring_version=SCORING_MODEL_VERSION,
        score=active_score,
        technical_score=technical_score,
        band=score_to_band(technical_score if risk_accepted else active_score),
        severity=severity,
        status=status,
        risk_accepted=risk_accepted,
        formula="clamp(severity_base * confidence * criticality * exposure * exploitability + min(15, (occ-1)*3), 0, 100)",
        factors=factors,
        missing_context=missing,
    )
