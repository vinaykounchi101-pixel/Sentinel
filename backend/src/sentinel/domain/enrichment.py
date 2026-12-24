"""Provider-independent optional vulnerability intelligence enrichment (Stage 4).

Default behavior:
- External enrichment is DISABLED by default.
- Zero API keys required.
- Zero source code, evidence, asset identifiers, or private data transmitted externally.
- External intelligence is clearly tagged with `source_kind="external_metadata"` to
  distinguish it from Sentinel-generated risk analysis.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class EnrichmentRecord:
    provider_id: str
    source_kind: str  # "local_manual" | "external_metadata"
    identifier: str
    fetched_at: str
    data: dict[str, Any]
    is_verified_external: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class IntelligenceProvider(ABC):
    """Abstract interface for future optional CVE/CVSS/EPSS/KEV enrichment providers."""

    @property
    @abstractmethod
    def provider_id(self) -> str: ...

    @property
    @abstractmethod
    def external_enabled(self) -> bool: ...

    @abstractmethod
    def lookup(self, identifier: str) -> EnrichmentRecord | None: ...


class LocalManualEnrichmentProvider(IntelligenceProvider):
    """Offline default provider storing only user-supplied/local metadata (no network)."""

    def __init__(self) -> None:
        self._cache: dict[str, EnrichmentRecord] = {}

    @property
    def provider_id(self) -> str:
        return "local_manual"

    @property
    def external_enabled(self) -> bool:
        return False

    def put_local_metadata(self, identifier: str, metadata: dict[str, Any]) -> EnrichmentRecord:
        record = EnrichmentRecord(
            provider_id=self.provider_id,
            source_kind="local_manual",
            identifier=identifier.strip(),
            fetched_at=datetime.now(timezone.utc).isoformat(),
            data=dict(metadata),
            is_verified_external=False,
        )
        self._cache[record.identifier] = record
        return record

    def lookup(self, identifier: str) -> EnrichmentRecord | None:
        return self._cache.get(identifier.strip())
