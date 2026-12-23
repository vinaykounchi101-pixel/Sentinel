"""Domain enums shared across Sentinel core, database, API, CLI, and tests."""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class Confidence(str, Enum):
    VERIFIED = "Verified"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    UNKNOWN = "Unknown"


class ProofStatus(str, Enum):
    CONFIRMED = "Confirmed"
    HEURISTIC = "Heuristic"
    INFORMATIONAL = "Informational"
    NOT_ASSESSED = "Not assessed"


class FindingStatus(str, Enum):
    OPEN = "Open"
    TRIAGED = "Triaged"
    FALSE_POSITIVE = "False Positive"
    ACCEPTED_RISK = "Accepted Risk"
    FIXED = "Fixed"
    REOPENED = "Reopened"


class JobStatus(str, Enum):
    QUEUED = "Queued"
    RUNNING = "Running"
    SUCCEEDED = "Succeeded"
    FAILED = "Failed"
    CANCELLED = "Cancelled"
    TIMED_OUT = "TimedOut"
    INTERRUPTED = "Interrupted"


class AssetType(str, Enum):
    DOMAIN = "domain"
    URL = "url"
    HOST = "host"
    IP = "ip"
    PORT = "port"
    SERVICE = "service"
    REPOSITORY = "repository"
    FILE = "file"
    PACKAGE = "package"
    CONTAINER = "container"
    CLOUD_RESOURCE = "cloud_resource"


class EvidenceTier(str, Enum):
    REDACTED_ORIGINAL = "redacted_original"
    NORMALIZED_FINDING = "normalized_finding"
    ENCRYPTED_UNREDACTED_FORENSIC = "encrypted_unredacted_forensic"  # OFF by default (ADR-0007)


VALID_FINDING_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.OPEN: {
        FindingStatus.TRIAGED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.FIXED,
    },
    FindingStatus.TRIAGED: {
        FindingStatus.OPEN,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.FIXED,
    },
    FindingStatus.FALSE_POSITIVE: {FindingStatus.REOPENED, FindingStatus.TRIAGED},
    FindingStatus.ACCEPTED_RISK: {FindingStatus.REOPENED, FindingStatus.TRIAGED},
    FindingStatus.FIXED: {FindingStatus.REOPENED},
    FindingStatus.REOPENED: {
        FindingStatus.TRIAGED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.FIXED,
    },
}


def validate_finding_transition(current: FindingStatus, target: FindingStatus) -> bool:
    return current == target or target in VALID_FINDING_TRANSITIONS.get(current, set())
