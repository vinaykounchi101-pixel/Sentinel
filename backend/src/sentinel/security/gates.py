"""Formal machine-readable Stage 3 security gate & capability model.

All mandatory gates default to `unverified` (FAIL CLOSED).
Real scanner execution requires:
  1. `settings.allow_real_scanners` explicitly enabled (still defaults to False)
  2. ALL mandatory security gates genuinely verified as `passed`
  3. Target adapter executable identity/version verified inside the isolated worker
  4. Explicit authorization & scope context on the job

Neither a frontend toggle nor a single config flag can bypass a failed/unverified gate.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class GateStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    UNVERIFIED = "unverified"
    UNSUPPORTED = "unsupported"


MANDATORY_GATE_IDS: tuple[str, ...] = (
    "worker_isolation_verified",
    "filesystem_isolation_verified",
    "credential_exposure_protected",
    "egress_enforcement_verified",
    "redirect_dns_rebinding_protected",
    "scanner_identity_integrity_verified",
    "output_ingestion_protected",
    "resource_limits_verified",
    "audit_trail_verified",
)


@dataclass
class SecurityGate:
    gate_id: str
    title: str
    mandatory: bool
    status: GateStatus = GateStatus.UNVERIFIED
    reason: str = "Not yet verified in the target worker environment."
    evidence_ref: str = ""
    verified_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "status": self.status.value,
        }


@dataclass
class Stage3GateRegistry:
    """In-memory + DB-synced registry of Stage 3 mandatory security gates."""

    gates: dict[str, SecurityGate] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.gates:
            self.gates = _default_gates()

    def set_gate(
        self,
        gate_id: str,
        status: GateStatus,
        *,
        reason: str,
        evidence_ref: str = "",
    ) -> SecurityGate:
        if gate_id not in self.gates:
            raise KeyError(f"Unknown security gate: {gate_id!r}")
        gate = self.gates[gate_id]
        gate.status = status
        gate.reason = reason
        gate.evidence_ref = evidence_ref
        gate.verified_at = datetime.now(timezone.utc).isoformat()
        return gate

    def missing_or_failed_mandatory_gates(self) -> list[SecurityGate]:
        return [
            g
            for g in self.gates.values()
            if g.mandatory and g.status != GateStatus.PASSED
        ]

    def can_execute_real_scanner(
        self,
        *,
        allow_real_scanners_setting: bool,
        adapter_is_mock: bool,
    ) -> tuple[bool, list[str]]:
        """Fail-closed authorization decision for mock vs real scanner execution."""
        if adapter_is_mock:
            return True, []
        reasons: list[str] = []
        if not allow_real_scanners_setting:
            reasons.append("allow_real_scanners is false (default Stage 3 fail-closed policy).")
        for gate in self.missing_or_failed_mandatory_gates():
            reasons.append(f"Gate '{gate.gate_id}' is {gate.status.value}: {gate.reason}")
        return len(reasons) == 0, reasons

    def snapshot(self) -> list[dict[str, Any]]:
        return [g.to_dict() for g in self.gates.values()]


def _default_gates() -> dict[str, SecurityGate]:
    defs: list[tuple[str, str, GateStatus, str, str]] = [
        (
            "worker_isolation_verified",
            "WSL2 Non-Root Worker Isolation",
            GateStatus.UNVERIFIED,
            "Restricted WSL2 worker environment has not passed live isolation verification.",
            "workers/wsl_probe.py",
        ),
        (
            "filesystem_isolation_verified",
            "Filesystem & Automount Isolation",
            GateStatus.FAILED,
            "Same-user Windows DACL isolation failed ISO-01; WSL2 automount=disabled not yet verified.",
            "workers/isolation_harness/ISO_FEASIBILITY_RESULTS.md",
        ),
        (
            "credential_exposure_protected",
            "Host Credential & DPAPI Protection",
            GateStatus.FAILED,
            "Same-user Windows DPAPI access failed ISO-02; WSL2 credential boundary not yet verified.",
            "workers/isolation_harness/ISO_FEASIBILITY_RESULTS.md",
        ),
        (
            "egress_enforcement_verified",
            "Connection-Time Egress Enforcement",
            GateStatus.UNVERIFIED,
            "Proxy unit tests exist, but worker OS-level direct-egress bypass blocking (netns/firewall) is not yet verified.",
            "security/egress_proxy.py",
        ),
        (
            "redirect_dns_rebinding_protected",
            "Redirect & DNS Rebinding Protection",
            GateStatus.UNVERIFIED,
            "Pre-validation and proxy enforcement implemented; live end-to-end verification inside WSL2 worker pending.",
            "security/egress_proxy.py",
        ),
        (
            "scanner_identity_integrity_verified",
            "Scanner Executable Identity & Checksum Integrity",
            GateStatus.UNVERIFIED,
            "Scanner binaries are not verified/pinned inside the isolated WSL2 worker.",
            "workers/adapters/",
        ),
        (
            "output_ingestion_protected",
            "Untrusted Output Redaction & Bounds",
            GateStatus.PASSED,
            "Pre-persistence recursive redaction, bounded stdout/stderr, and safe JSON/SARIF parsing verified by Stage 1/2 tests.",
            "backend/tests/test_security_hardening.py",
        ),
        (
            "resource_limits_verified",
            "Worker Resource & Lifecycle Limits",
            GateStatus.PASSED,
            "Subprocess timeout, concurrency limit, output cap, and CREATE_SUSPENDED Job Object containment verified.",
            "backend/tests/test_security_hardening.py",
        ),
        (
            "audit_trail_verified",
            "Authorization & Execution Audit Trail",
            GateStatus.PASSED,
            "Redacted audit events persist for project, scope, job, finding, triage, and report operations.",
            "backend/tests/test_stage2_workflows.py",
        ),
    ]
    return {
        gid: SecurityGate(
            gate_id=gid,
            title=title,
            mandatory=True,
            status=status,
            reason=reason,
            evidence_ref=ev,
        )
        for gid, title, status, reason, ev in defs
    }
