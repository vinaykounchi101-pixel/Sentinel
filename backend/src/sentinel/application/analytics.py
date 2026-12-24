"""Stage 4 Security Analytics & Intelligence Services (grounded strictly in SQLite data).

Never fabricates findings, risk scores, CVSS/EPSS/KEV values, or historical trends.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.domain.risk_scoring import (
    SCORING_MODEL_VERSION,
    RiskScoreExplanation,
    calculate_finding_risk,
)
from sentinel.infrastructure.orm import (
    AssetORM,
    FindingORM,
    ProjectORM,
    ScanJobORM,
    SourceFindingORM,
)

_RESOLVED_STATUSES = frozenset({"Fixed", "False Positive", "Accepted Risk"})


def compute_and_apply_finding_risk(db: Session, finding: FindingORM) -> RiskScoreExplanation:
    asset = db.get(AssetORM, finding.asset_id) if finding.asset_id else None
    expl = calculate_finding_risk(
        severity=finding.severity,
        confidence=finding.confidence,
        status=finding.status,
        occurrence_count=finding.occurrence_count,
        asset_criticality=asset.criticality if asset else "unknown",
        asset_exposure=asset.exposure if asset else "unknown",
        exploitability=finding.exploitability,
    )
    finding.risk_score = expl.score
    finding.risk_band = expl.band
    finding.scoring_version = expl.scoring_version
    return expl


def get_finding_risk_explanation(db: Session, finding_id: str) -> dict[str, Any]:
    finding = db.get(FindingORM, finding_id)
    if finding is None:
        raise LookupError("Finding not found.")
    asset = db.get(AssetORM, finding.asset_id) if finding.asset_id else None
    expl = calculate_finding_risk(
        severity=finding.severity,
        confidence=finding.confidence,
        status=finding.status,
        occurrence_count=finding.occurrence_count,
        asset_criticality=asset.criticality if asset else "unknown",
        asset_exposure=asset.exposure if asset else "unknown",
        exploitability=finding.exploitability,
    )
    age_days = max(0, (datetime.now(timezone.utc) - _as_utc(finding.first_seen)).days)
    return {
        "finding_id": finding.id,
        "title": finding.title,
        "age_days": age_days,
        **expl.to_dict(),
    }


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_project_intelligence(db: Session, project_id: str) -> dict[str, Any]:
    project = db.get(ProjectORM, project_id)
    if project is None:
        raise LookupError("Project not found.")
    assets = db.scalars(select(AssetORM).where(AssetORM.project_id == project_id)).all()
    findings = db.scalars(select(FindingORM).where(FindingORM.project_id == project_id)).all()

    total_assets = len(assets)
    assessed_assets = sum(1 for a in assets if a.last_assessed_at is not None)
    coverage_pct = round((assessed_assets / total_assets) * 100.0, 1) if total_assets else 0.0

    open_findings = [f for f in findings if f.status not in _RESOLVED_STATUSES]
    resolved_findings = [f for f in findings if f.status in _RESOLVED_STATUSES]
    crit_high = sum(1 for f in open_findings if f.severity in {"Critical", "High"})
    recurring = sum(1 for f in findings if f.occurrence_count > 1)
    active_scores = [compute_and_apply_finding_risk(db, f).score for f in open_findings]
    max_risk = round(max(active_scores), 1) if active_scores else 0.0
    avg_risk = round(sum(active_scores) / len(active_scores), 1) if active_scores else 0.0
    remediation_pct = round((len(resolved_findings) / len(findings)) * 100.0, 1) if findings else 0.0

    return {
        "project_id": project.id,
        "project_name": project.name,
        "scoring_version": SCORING_MODEL_VERSION,
        "total_assets": total_assets,
        "assessed_assets": assessed_assets,
        "assessment_coverage_pct": coverage_pct,
        "total_findings": len(findings),
        "open_findings": len(open_findings),
        "resolved_findings": len(resolved_findings),
        "critical_high_open": crit_high,
        "recurring_findings": recurring,
        "max_risk_score": max_risk,
        "avg_risk_score": avg_risk,
        "remediation_progress_pct": remediation_pct,
    }


def get_asset_intelligence(db: Session, *, project_id: str | None = None) -> list[dict[str, Any]]:
    q = select(AssetORM)
    if project_id:
        q = q.where(AssetORM.project_id == project_id)
    assets = db.scalars(q.order_by(AssetORM.last_seen.desc())).all()
    results: list[dict[str, Any]] = []
    for a in assets:
        f_list = db.scalars(select(FindingORM).where(FindingORM.asset_id == a.id)).all()
        open_f = [f for f in f_list if f.status not in _RESOLVED_STATUSES]
        scores = [compute_and_apply_finding_risk(db, f).score for f in open_f]
        results.append(
            {
                "id": a.id,
                "project_id": a.project_id,
                "asset_type": a.asset_type,
                "value": a.value,
                "criticality": a.criticality,
                "exposure": a.exposure,
                "tags": a.tags_json or [],
                "assessed": a.last_assessed_at is not None,
                "last_assessed_at": a.last_assessed_at.isoformat() if a.last_assessed_at else None,
                "total_findings": len(f_list),
                "open_findings": len(open_f),
                "max_risk_score": round(max(scores), 1) if scores else 0.0,
                "avg_risk_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
                "scoring_version": SCORING_MODEL_VERSION,
            }
        )
    results.sort(key=lambda x: x["max_risk_score"], reverse=True)
    return results


def get_recurring_findings(db: Session, *, project_id: str | None = None) -> list[dict[str, Any]]:
    q = select(FindingORM).where(FindingORM.occurrence_count > 1)
    if project_id:
        q = q.where(FindingORM.project_id == project_id)
    rows = db.scalars(q.order_by(FindingORM.occurrence_count.desc(), FindingORM.risk_score.desc())).all()
    return [
        {
            "id": f.id,
            "project_id": f.project_id,
            "title": f.title,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "risk_band": f.risk_band,
            "status": f.status,
            "category": f.category,
            "occurrence_count": f.occurrence_count,
            "first_seen": f.first_seen.isoformat(),
            "last_seen": f.last_seen.isoformat(),
        }
        for f in rows
    ]


def compare_assessments(db: Session, *, base_job_id: str, target_job_id: str) -> dict[str, Any]:
    """Compare two assessment jobs using stable finding fingerprints."""
    base_job = db.get(ScanJobORM, base_job_id)
    target_job = db.get(ScanJobORM, target_job_id)
    if base_job is None or target_job is None:
        raise LookupError("One or both assessment jobs were not found.")
    if base_job.project_id != target_job.project_id:
        raise ValueError("Can only compare assessment jobs belonging to the same project.")

    def _findings_for_job(job_id: str) -> dict[str, FindingORM]:
        sf_rows = db.scalars(select(SourceFindingORM).where(SourceFindingORM.scan_job_id == job_id)).all()
        by_fp: dict[str, FindingORM] = {}
        for sf in sf_rows:
            f = db.get(FindingORM, sf.finding_id)
            if f is not None:
                by_fp[f.fingerprint] = f
        return by_fp

    base_map = _findings_for_job(base_job_id)
    target_map = _findings_for_job(target_job_id)
    base_fps = set(base_map.keys())
    target_fps = set(target_map.keys())

    new_fps = target_fps - base_fps
    resolved_fps = base_fps - target_fps
    recurring_fps = base_fps & target_fps

    def _brief(f: FindingORM) -> dict[str, Any]:
        return {
            "id": f.id,
            "fingerprint": f.fingerprint,
            "source_rule_id": f.source_rule_id,
            "title": f.title,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "risk_band": f.risk_band,
            "status": f.status,
            "endpoint_or_location": f.endpoint_or_location,
        }

    return {
        "project_id": base_job.project_id,
        "scoring_version": SCORING_MODEL_VERSION,
        "base_job": {
            "id": base_job.id,
            "target": base_job.target,
            "is_mock": base_job.is_mock,
            "created_at": base_job.created_at.isoformat(),
            "status": base_job.status,
        },
        "target_job": {
            "id": target_job.id,
            "target": target_job.target,
            "is_mock": target_job.is_mock,
            "created_at": target_job.created_at.isoformat(),
            "status": target_job.status,
        },
        "summary": {
            "newly_discovered": len(new_fps),
            "resolved": len(resolved_fps),
            "recurring": len(recurring_fps),
        },
        "newly_discovered": [_brief(target_map[fp]) for fp in sorted(new_fps)],
        "resolved": [_brief(base_map[fp]) for fp in sorted(resolved_fps)],
        "recurring": [_brief(target_map[fp]) for fp in sorted(recurring_fps)],
    }


def get_remediation_intelligence(db: Session, *, project_id: str | None = None) -> dict[str, Any]:
    q = select(FindingORM)
    if project_id:
        q = q.where(FindingORM.project_id == project_id)
    findings = db.scalars(q).all()
    now = datetime.now(timezone.utc)

    groups: dict[str, dict[str, Any]] = {}
    overdue: list[dict[str, Any]] = []
    open_count = 0
    resolved_count = 0

    for f in findings:
        is_resolved = f.status in _RESOLVED_STATUSES
        if is_resolved:
            resolved_count += 1
        else:
            open_count += 1
            if f.remediation_due_at is not None and _as_utc(f.remediation_due_at) < now:
                overdue.append(
                    {
                        "id": f.id,
                        "title": f.title,
                        "severity": f.severity,
                        "risk_score": f.risk_score,
                        "due_at": f.remediation_due_at.isoformat(),
                    }
                )
        key = (f.remediation or "General hardening").strip()[:160]
        grp = groups.setdefault(
            key,
            {"remediation": key, "count": 0, "open_count": 0, "max_risk_score": 0.0, "finding_ids": []},
        )
        grp["count"] += 1
        if not is_resolved:
            grp["open_count"] += 1
        grp["max_risk_score"] = max(grp["max_risk_score"], float(f.risk_score or 0.0))
        grp["finding_ids"].append(f.id)

    sorted_groups = sorted(groups.values(), key=lambda g: (g["open_count"], g["max_risk_score"]), reverse=True)
    return {
        "total_findings": len(findings),
        "open_count": open_count,
        "resolved_count": resolved_count,
        "overdue_count": len(overdue),
        "overdue_findings": overdue,
        "grouped_actions": sorted_groups,
        "note": "Remediation guidance is deterministic and advisory only. Sentinel never modifies target code or infrastructure automatically.",
    }


def get_posture_dashboard(db: Session, *, project_id: str | None = None) -> dict[str, Any]:
    q_f = select(FindingORM)
    q_p = select(ProjectORM)
    if project_id:
        q_f = q_f.where(FindingORM.project_id == project_id)
        q_p = q_p.where(ProjectORM.id == project_id)
    findings = db.scalars(q_f).all()
    projects = db.scalars(q_p).all()

    sev_dist: dict[str, int] = {}
    risk_dist: dict[str, int] = {}
    cat_dist: dict[str, int] = {}
    trends_by_day: dict[str, dict[str, int]] = {}
    open_count = 0
    resolved_count = 0
    recurring_count = 0

    for f in findings:
        compute_and_apply_finding_risk(db, f)
        sev_dist[f.severity] = sev_dist.get(f.severity, 0) + 1
        risk_dist[f.risk_band] = risk_dist.get(f.risk_band, 0) + 1
        cat_dist[f.category] = cat_dist.get(f.category, 0) + 1
        if f.status in _RESOLVED_STATUSES:
            resolved_count += 1
        else:
            open_count += 1
        if f.occurrence_count > 1:
            recurring_count += 1
        day = _as_utc(f.first_seen).strftime("%Y-%m-%d")
        bucket = trends_by_day.setdefault(day, {"findings_discovered": 0})
        bucket["findings_discovered"] += 1

    project_risks = [get_project_intelligence(db, p.id) for p in projects]
    project_risks.sort(key=lambda x: x["max_risk_score"], reverse=True)
    asset_risks = get_asset_intelligence(db, project_id=project_id)[:5]
    remediation = get_remediation_intelligence(db, project_id=project_id)

    db.commit()
    return {
        "scoring_version": SCORING_MODEL_VERSION,
        "totals": {
            "findings": len(findings),
            "open": open_count,
            "resolved": resolved_count,
            "recurring": recurring_count,
            "overdue_remediation": remediation["overdue_count"],
        },
        "severity_distribution": sev_dist,
        "risk_distribution": risk_dist,
        "category_distribution": cat_dist,
        "top_risk_projects": project_risks[:5],
        "top_risk_assets": asset_risks,
        "trends": [{"date": d, **v} for d, v in sorted(trends_by_day.items())],
        "remediation_progress_pct": round((resolved_count / len(findings)) * 100.0, 1) if findings else 0.0,
        "is_mock_data": True,
    }
