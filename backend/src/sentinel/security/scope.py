"""Authorized target scope validation & SSRF/private/metadata IP defenses (SRS-PROJ-004/005, SRS-NFR-SEC-006)."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class ScopeViolationError(ValueError):
    """Raised when a target violates scope allowlists, exclusions, or SSRF IP policy."""


@dataclass(frozen=True)
class TargetValidationResult:
    target: str
    normalized_host: str
    target_kind: str  # "url", "host", "ip", "cidr", "local_repo"
    is_private_or_loopback: bool


def _parse_ip_if_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip("[]")
    try:
        ip = ipaddress.ip_address(cleaned)
        # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        return None


def _is_blocked_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip in CLOUD_METADATA_IPS
        or ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def validate_ip_policy(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_local_lab: bool = False,
) -> None:
    """Enforce SSRF/metadata/private IP policy."""
    if ip in CLOUD_METADATA_IPS or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ScopeViolationError(f"Blocked destination IP (metadata/link-local/multicast/unspecified): {ip}")
    if _is_blocked_public_ip(ip) and not allow_private_local_lab:
        raise ScopeViolationError(
            f"Private/loopback IP {ip} is blocked under public-target profile. "
            "Use an explicit local-lab profile for authorized private testing."
        )


def validate_target_for_scope(
    target: str,
    *,
    allowed_targets: list[str],
    excluded_targets: list[str] | None = None,
    allow_private_local_lab: bool = False,
    resolve_dns: bool = False,
) -> TargetValidationResult:
    """Validate target syntax, allow/exclude scope rules, and IP/SSRF policy."""
    raw = (target or "").strip()
    if not raw:
        raise ScopeViolationError("Target cannot be empty.")

    # Reject shell metacharacters outright (defense-in-depth alongside shell=False)
    for bad in (";", "|", "&", "`", "$(", "\r", "\n", "\x00"):
        if bad in raw:
            raise ScopeViolationError(f"Target contains disallowed character sequence: {bad!r}")

    excluded = excluded_targets or []
    if _matches_any(raw, excluded):
        raise ScopeViolationError(f"Target {raw!r} is explicitly excluded by scope policy.")

    if allowed_targets and not _matches_any(raw, allowed_targets):
        raise ScopeViolationError(f"Target {raw!r} is outside the project's authorized scope.")

    # Local synthetic repo target for Stage 1 mock code scans
    if raw.startswith("repo://"):
        return TargetValidationResult(
            target=raw,
            normalized_host=raw,
            target_kind="local_repo",
            is_private_or_loopback=True,
        )

    parsed = urlparse(raw)
    if parsed.scheme:
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ScopeViolationError(f"Unsupported URL scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise ScopeViolationError(f"URL missing hostname: {raw!r}")
        host = parsed.hostname.lower()
        kind = "url"
    else:
        host = raw.lower()
        kind = "host"

    ip = _parse_ip_if_literal(host)
    if ip is not None:
        validate_ip_policy(ip, allow_private_local_lab=allow_private_local_lab)
        return TargetValidationResult(
            target=raw,
            normalized_host=str(ip),
            target_kind="ip",
            is_private_or_loopback=_is_blocked_public_ip(ip),
        )

    # Hostname-level quick check for localhost aliases
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
        if not allow_private_local_lab:
            raise ScopeViolationError(
                f"Loopback hostname {host!r} is blocked under public-target profile."
            )
        return TargetValidationResult(
            target=raw,
            normalized_host=host,
            target_kind=kind,
            is_private_or_loopback=True,
        )

    is_priv = False
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ScopeViolationError(f"Failed to resolve hostname {host!r}: {exc}") from exc
        for info in infos:
            resolved_ip = _parse_ip_if_literal(info[4][0])
            if resolved_ip is not None:
                validate_ip_policy(resolved_ip, allow_private_local_lab=allow_private_local_lab)
                if _is_blocked_public_ip(resolved_ip):
                    is_priv = True

    return TargetValidationResult(
        target=raw,
        normalized_host=host,
        target_kind=kind,
        is_private_or_loopback=is_priv,
    )


def _matches_any(target: str, rules: list[str]) -> bool:
    t = target.strip().lower()
    t_host = (urlparse(t).hostname or t).lower()
    t_ip = _parse_ip_if_literal(t_host)

    for rule in rules:
        r = rule.strip().lower()
        if not r:
            continue
        if t == r or t_host == r:
            return True
        if t.startswith(r.rstrip("/") + "/"):
            return True
        r_host = (urlparse(r).hostname or r).lower()
        if t_host == r_host:
            return True
        # CIDR matching
        if "/" in r and not r.startswith(("http://", "https://", "repo://")) and t_ip is not None:
            try:
                net = ipaddress.ip_network(r, strict=False)
                if t_ip in net:
                    return True
            except ValueError:
                pass
        # Wildcard subdomain (*.example.com)
        if r.startswith("*.") and t_host.endswith(r[1:]):
            return True
    return False
