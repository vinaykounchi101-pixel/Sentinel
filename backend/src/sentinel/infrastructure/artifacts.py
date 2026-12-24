"""Tier 1 Redacted Original-Format artifact store & controlled temp workspace (SRS-EVID-001..006)."""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.security.paths import (
    apply_current_user_only_acl,
    atomic_write_protected_bytes,
    resolve_within_root,
)
from sentinel.security.redaction import redact_value


@dataclass(frozen=True)
class StoredArtifact:
    relative_path: str
    size_bytes: int
    sha256: str
    mime_type: str
    evidence_tier: str
    redaction_status: str


class ArtifactStore:
    """Stores ONLY Tier 1 Redacted Original-Format scanner output by default."""

    def __init__(
        self,
        *,
        artifacts_root: Path,
        temp_root: Path,
        max_output_bytes: int = 2_097_152,
        require_acl: bool = True,
    ) -> None:
        self.artifacts_root = artifacts_root
        self.temp_root = temp_root
        self.max_output_bytes = max_output_bytes
        self.require_acl = require_acl
        self.artifacts_root.mkdir(parents=True, exist_ok=True)
        self.temp_root.mkdir(parents=True, exist_ok=True)
        apply_current_user_only_acl(self.artifacts_root, required=self.require_acl)
        apply_current_user_only_acl(self.temp_root, required=self.require_acl)

    def create_job_temp_dir(self, job_id: str) -> Path:
        """Create a unique user-DACL per-job temporary workspace off C:."""
        temp_dir = resolve_within_root(self.temp_root, job_id)
        temp_dir.mkdir(parents=True, exist_ok=True)
        apply_current_user_only_acl(temp_dir, required=self.require_acl)
        return temp_dir

    def delete_job_temp_dir(self, job_id: str) -> bool:
        """Delete a job's temporary workspace immediately after ingest or failure."""
        temp_dir = resolve_within_root(self.temp_root, job_id)
        if temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=False)
            return True
        return False

    def purge_orphaned_temp_dirs(self) -> int:
        """Startup crash-recovery purge: delete all leftover per-job temp directories."""
        removed = 0
        if not self.temp_root.exists():
            return 0
        for child in list(self.temp_root.iterdir()):
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
            elif child.is_file():
                try:
                    child.unlink()
                    removed += 1
                except OSError:
                    pass
        return removed

    def save_redacted_json(self, *, job_id: str, payload: dict[str, Any] | list[Any]) -> StoredArtifact:
        """Recursively redact payload BEFORE persistent write; compute SHA-256."""
        redacted = redact_value(payload)
        encoded = json.dumps(redacted, indent=2, default=str).encode("utf-8")
        if len(encoded) > self.max_output_bytes:
            raise ValueError(
                f"Output size {len(encoded)} bytes exceeds configured limit {self.max_output_bytes}."
            )
        filename = f"{job_id}.redacted.json"
        dest = resolve_within_root(self.artifacts_root, filename)
        atomic_write_protected_bytes(dest, encoded, require_acl=self.require_acl)
        return StoredArtifact(
            relative_path=filename,
            size_bytes=len(encoded),
            sha256=hashlib.sha256(encoded).hexdigest(),
            mime_type="application/json",
            evidence_tier="redacted_original",
            redaction_status="redacted",
        )

    def read_artifact(self, relative_path: str) -> bytes:
        target = resolve_within_root(self.artifacts_root, relative_path)
        return target.read_bytes()
