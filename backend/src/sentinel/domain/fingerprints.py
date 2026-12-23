"""Stable deduplication fingerprinting for normalized findings (SRS-FIND-003)."""

from __future__ import annotations

import hashlib


def compute_finding_fingerprint(
    *,
    project_id: str,
    adapter_id: str,
    source_rule_id: str,
    asset_canonical_key: str,
    endpoint_or_location: str = "",
) -> str:
    """Compute a deterministic SHA-256 fingerprint scoped to a project.

    Never deduplicates solely by title/severity or across different projects.
    """
    raw = "|".join(
        [
            project_id.strip().lower(),
            adapter_id.strip().lower(),
            source_rule_id.strip().lower(),
            asset_canonical_key.strip().lower(),
            endpoint_or_location.strip().lower(),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def canonicalize_asset_key(asset_type: str, raw_key: str) -> str:
    """Basic deterministic canonicalization for asset identity."""
    return f"{asset_type.strip().lower()}::{raw_key.strip().lower().rstrip('/')}"
