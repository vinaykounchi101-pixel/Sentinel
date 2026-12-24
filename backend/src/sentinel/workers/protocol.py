"""Versioned scanner adapter interface and worker contract (SRS-INT-001)."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class AdapterMetadata:
    adapter_id: str
    adapter_version: str
    tool_name: str
    tool_version: str
    is_mock: bool
    capabilities: list[str]
    license_note: str


@dataclass(frozen=True)
class JobExecutionRequest:
    job_id: str
    project_id: str
    target: str
    options: dict[str, Any]
    max_output_bytes: int
    timeout_seconds: int


@dataclass(frozen=True)
class RawAdapterFinding:
    source_rule_id: str
    title: str
    description: str
    endpoint_or_location: str
    source_severity: str
    confidence: str
    proof_status: str
    remediation: str
    evidence_snippet: str
    raw_fields: dict[str, Any] = field(default_factory=dict)
    category: str = "Web & API"
    priority: str = "P3"


@dataclass(frozen=True)
class JobExecutionResult:
    exit_code: int
    tool_version: str
    rules_version: str
    original_output: dict[str, Any]
    findings: list[RawAdapterFinding]
    error_message: str | None = None


class ScannerAdapter(ABC):
    """Abstract contract implemented by all Sentinel adapters (mock in Stage 1)."""

    @property
    @abstractmethod
    def metadata(self) -> AdapterMetadata: ...

    @abstractmethod
    def run(
        self,
        request: JobExecutionRequest,
        *,
        cancel_event: threading.Event,
        on_progress: Callable[[int], None],
    ) -> JobExecutionResult: ...
