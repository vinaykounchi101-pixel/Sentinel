"""Central network-target policy, SSRF, DNS rebinding & redirect enforcement.

Implements SRS-PROJ-004/005 and SRS-NFR-SEC-006:
- Validates scheme, hostname, port, alternate IP representations (decimal/hex/octal/short),
  IPv4-mapped IPv6 addresses, and authorization scope allow/exclude lists.
- Blocks loopback, private, link-local, multicast, unspecified, reserved, and cloud
  metadata destinations unless an explicit authorized local-lab policy permits
  private/loopback testing (metadata/link-local/multicast/unspecified ALWAYS blocked).
- Provides `resolve_and_pin_target` and `validate_redirect_hop` so future network-capable
  adapters pin connections to the exact validated IP resolution and revalidate every redirect.

Architectural Note:
Full OS-enforced connection-time egress prevention requires a dedicated egress proxy or
network sandbox. Real scanner execution remains disabled (`allow_real_scanners=false`).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),  # AWS ECS task metadata
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud metadata
        ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDSv2 IPv6
    }
)

CLOUD_METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
        "metadata.aws.internal",
    }
)

ALLOWED_SCHEMES = frozenset({"http", "https"})
MAX_REDIRECTS_DEFAULT = 5

# Alternate IPv4 forms: decimal integer, hex (0x...), octal (0177.0.0.1), or shorthand (127.1)
_ALT_IPV4_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)(?:\.(?:0x[0-9a-fA-F]+|\d+)){0,3}$")


class ScopeViolationError(ValueError):
    """Raised when a target violates scope allowlists, exclusions, or SSRF IP policy."""


@dataclass(frozen=True)
class TargetValidationResult:
    target: str
    normalized_host: str
    target_kind: str  # "url", "host", "ip", "cidr", "local_repo"
    is_private_or_loopback: bool
    scheme: str = ""
    port: int | None = None
    resolved_ips: tuple[str, ...] = ()
    pinned_ip: str | None = None
    # Explicit Stage 1 boundary: control-plane pre-validation is NOT connection-time enforcement.
    enforcement_level: str = "pre_validation_only"
    connection_time_enforced: bool = False


DnsResolver = Callable[[str, int | None], list[str]]


def default_dns_resolver(host: str, port: int | None = None) -> list[str]:
    """Resolve hostname via OS DNS and return unique IP strings (IPv4 & IPv6)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeViolationError(f"Failed to resolve hostname {host!r}: {exc}") from exc
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        raw_ip = info[4][0]
        if raw_ip not in seen:
            seen.add(raw_ip)
            ips.append(raw_ip)
    if not ips:
        raise ScopeViolationError(f"Hostname {host!r} resolved to zero IP addresses.")
    return ips


def _parse_ip_if_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip().strip("[]")
    if not cleaned:
        return None
    # Strip IPv6 zone index if present (e.g. fe80::1%eth0)
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    # Handle alternate IPv4 representations (decimal, hex, octal, shorthand)
    if _ALT_IPV4_RE.match(cleaned):
        try:
            packed = socket.inet_aton(cleaned)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass
    return None


def _is_always_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip in CLOUD_METADATA_IPS
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
    )


def _is_blocked_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        _is_always_blocked_ip(ip)
        or ip.is_loopback
        or ip.is_private
        or ip.is_reserved
    )


def validate_ip_policy(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_local_lab: bool = False,
) -> None:
    """Enforce SSRF/metadata/private/reserved IP policy."""
    # Unwrap IPv4-mapped IPv6 addresses defensively even if caller passed raw object
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if _is_always_blocked_ip(ip):
        raise ScopeViolationError(
            f"Blocked destination IP (metadata/link-local/multicast/unspecified): {ip}"
        )
    if _is_blocked_public_ip(ip) and not allow_private_local_lab:
        raise ScopeViolationError(
            f"Private/loopback/reserved IP {ip} is blocked under public-target profile. "
            "Use an explicit local-lab profile for authorized private testing."
        )


def _validate_port(port: int | None) -> None:
    if port is not None and not (1 <= port <= 65535):
        raise ScopeViolationError(f"Invalid destination port: {port}")


def validate_target_for_scope(
    target: str,
    *,
    allowed_targets: list[str],
    excluded_targets: list[str] | None = None,
    allow_private_local_lab: bool = False,
    resolve_dns: bool = True,
    dns_resolver: DnsResolver | None = None,
) -> TargetValidationResult:
    """Validate target syntax, scheme, port, allow/exclude scope rules, DNS, and IP policy."""
    raw = (target or "").strip()
    if not raw:
        raise ScopeViolationError("Target cannot be empty.")

    # Reject shell metacharacters / control characters outright
    for bad in (";", "|", "&", "`", "$(", "\r", "\n", "\x00"):
        if bad in raw:
            raise ScopeViolationError(f"Target contains disallowed character sequence: {bad!r}")

    excluded = excluded_targets or []
    if _matches_any(raw, excluded):
        raise ScopeViolationError("Target is explicitly excluded by scope policy.")

    if allowed_targets and not _matches_any(raw, allowed_targets):
        raise ScopeViolationError("Target is outside the project's authorized scope.")

    # Local synthetic repo target for Stage 1 mock code scans
    if raw.startswith("repo://"):
        return TargetValidationResult(
            target=raw,
            normalized_host=raw,
            target_kind="local_repo",
            is_private_or_loopback=True,
            scheme="repo",
        )

    parsed = urlparse(raw)
    scheme = ""
    port: int | None = None
    if parsed.scheme:
        scheme = parsed.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise ScopeViolationError(f"Unsupported URL scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise ScopeViolationError("URL missing hostname.")
        host = parsed.hostname.lower().rstrip(".")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ScopeViolationError(f"Malformed URL port: {exc}") from exc
        if port is None:
            port = 443 if scheme == "https" else 80
        _validate_port(port)
        kind = "url"
    else:
        host = raw.lower().rstrip(".")
        kind = "host"

    # Block known cloud metadata hostnames unconditionally
    if host in CLOUD_METADATA_HOSTNAMES:
        raise ScopeViolationError(f"Cloud metadata hostname blocked: {host!r}")

    ip = _parse_ip_if_literal(host)
    if ip is not None:
        validate_ip_policy(ip, allow_private_local_lab=allow_private_local_lab)
        return TargetValidationResult(
            target=raw,
            normalized_host=str(ip),
            target_kind="ip",
            is_private_or_loopback=_is_blocked_public_ip(ip),
            scheme=scheme,
            port=port,
            resolved_ips=(str(ip),),
            pinned_ip=str(ip),
        )

    # Hostname-level check for localhost aliases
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
            scheme=scheme,
            port=port,
            resolved_ips=("127.0.0.1",),
            pinned_ip="127.0.0.1",
        )

    is_priv = False
    resolved_ips: list[str] = []
    if resolve_dns:
        resolver = dns_resolver or default_dns_resolver
        raw_ips = resolver(host, port)
        if not raw_ips:
            raise ScopeViolationError(f"Hostname {host!r} resolved to zero IP addresses.")
        for ip_str in raw_ips:
            resolved_ip = _parse_ip_if_literal(ip_str)
            if resolved_ip is None:
                raise ScopeViolationError(f"Resolver returned invalid IP {ip_str!r} for {host!r}.")
            validate_ip_policy(resolved_ip, allow_private_local_lab=allow_private_local_lab)
            if _is_blocked_public_ip(resolved_ip):
                is_priv = True
            resolved_ips.append(str(resolved_ip))

    return TargetValidationResult(
        target=raw,
        normalized_host=host,
        target_kind=kind,
        is_private_or_loopback=is_priv,
        scheme=scheme,
        port=port,
        resolved_ips=tuple(resolved_ips),
        pinned_ip=resolved_ips[0] if resolved_ips else None,
    )


class NetworkTargetPolicy:
    """Central connection-time policy for future network-capable adapters.

    Pins validated DNS resolutions and revalidates every redirect hop so DNS rebinding
    or cross-scope redirects cannot escape the project's authorized target boundary.
    """

    def __init__(
        self,
        *,
        allowed_targets: list[str],
        excluded_targets: list[str] | None = None,
        allow_private_local_lab: bool = False,
        max_redirects: int = MAX_REDIRECTS_DEFAULT,
        dns_resolver: DnsResolver | None = None,
    ) -> None:
        self.allowed_targets = list(allowed_targets)
        self.excluded_targets = list(excluded_targets or [])
        self.allow_private_local_lab = allow_private_local_lab
        self.max_redirects = max(0, int(max_redirects))
        self.dns_resolver = dns_resolver or default_dns_resolver

    def resolve_and_pin_target(self, target: str) -> TargetValidationResult:
        """Resolve DNS once, validate every IP, and return a pre-validated descriptor.

        IMPORTANT (Stage 2/3 Gate):
        In Stage 1 this method performs **control-plane pre-validation only**
        (`enforcement_level="pre_validation_only"`, `connection_time_enforced=False`).
        Actual connection-time DNS pinning and redirect enforcement require either a
        custom transport wrapper or an enforcing egress proxy for external scanners.
        """
        return validate_target_for_scope(
            target,
            allowed_targets=self.allowed_targets,
            excluded_targets=self.excluded_targets,
            allow_private_local_lab=self.allow_private_local_lab,
            resolve_dns=True,
            dns_resolver=self.dns_resolver,
        )

    @staticmethod
    def require_connection_time_enforcer(*, adapter_is_mock: bool, has_enforcing_transport: bool = False) -> None:
        """Mandatory Stage 2/3 gate: refuse non-mock network scanners without transport enforcement."""
        if not adapter_is_mock and not has_enforcing_transport:
            raise ScopeViolationError(
                "Connection-time SSRF/DNS-pinning transport or egress proxy is required "
                "before non-mock network adapters may execute (Stage 2/3 gate)."
            )

    def assert_pinned_connection_unchanged(
        self,
        pinned: TargetValidationResult,
        connect_ip: str,
    ) -> None:
        """Reject DNS rebinding if the connection IP differs from the validated pinned set."""
        parsed = _parse_ip_if_literal(connect_ip)
        if parsed is None:
            raise ScopeViolationError(f"Invalid connection IP: {connect_ip!r}")
        validate_ip_policy(parsed, allow_private_local_lab=self.allow_private_local_lab)
        if pinned.resolved_ips and str(parsed) not in pinned.resolved_ips:
            raise ScopeViolationError(
                f"DNS rebinding detected: connection IP {parsed} does not match validated set {pinned.resolved_ips}."
            )

    def validate_redirect_hop(
        self,
        *,
        current_url: str,
        location_header: str,
        visited_urls: set[str],
        redirect_count: int,
    ) -> TargetValidationResult:
        """Revalidate redirect target URL against scope, loops, max redirects, DNS, and IP policy."""
        if redirect_count >= self.max_redirects:
            raise ScopeViolationError(f"Redirect limit exceeded ({self.max_redirects}).")
        if not location_header or not location_header.strip():
            raise ScopeViolationError("Empty redirect Location header.")
        next_url = urljoin(current_url, location_header.strip())
        if next_url in visited_urls:
            raise ScopeViolationError(f"Redirect loop detected at {next_url!r}.")
        return self.resolve_and_pin_target(next_url)


def _matches_any(target: str, rules: list[str]) -> bool:
    t = target.strip().lower()
    t_host = (urlparse(t).hostname or t).lower().rstrip(".")
    t_ip = _parse_ip_if_literal(t_host)

    for rule in rules:
        r = rule.strip().lower()
        if not r:
            continue
        if t == r or t_host == r:
            return True
        if t.startswith(r.rstrip("/") + "/"):
            return True
        r_host = (urlparse(r).hostname or r).lower().rstrip(".")
        if t_host == r_host:
            return True
        # Match normalized IPv4 alternate representations (e.g. 2130706433 vs 127.0.0.1)
        r_ip = _parse_ip_if_literal(r_host)
        if t_ip is not None and r_ip is not None and t_ip == r_ip:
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
