"""Connection-time egress-enforcing HTTP/CONNECT proxy for Stage 3 scanners.

Design:
- Resolves DNS at **connection time** and connects directly to the validated IP socket
  (eliminating DNS-rebinding TOCTOU between validation and TCP connect).
- Blocks loopback, private, link-local, multicast, unspecified, reserved, and cloud
  metadata destinations (IPv4, IPv6, and IPv4-mapped IPv6) unless explicitly allowed
  by a narrow local-lab policy.
- Enforces allowed host scope, exclusions, schemes, and port allowlists.
- Revalidates redirect `Location` headers on proxied plain HTTP responses.
- Records every allow/deny enforcement decision (redacted, no secrets).
- Fails closed whenever resolution, policy check, or upstream connection fails.

IMPORTANT:
A proxy only enforces outbound traffic when the worker environment ALSO prevents direct
egress (e.g., WSL2 network namespace / iptables / firewall rules owned by root).
Until OS-level bypass blocking is verified, real network scanning remains disabled.
"""

from __future__ import annotations

import http.server
import socket
import socketserver
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

from sentinel.security.redaction import redact_text
from sentinel.security.scope import (
    CLOUD_METADATA_HOSTNAMES,
    DnsResolver,
    ScopeViolationError,
    _parse_ip_if_literal,
    default_dns_resolver,
    validate_ip_policy,
    validate_target_for_scope,
)

DEFAULT_ALLOWED_PORTS = frozenset({80, 443})


@dataclass(frozen=True)
class EgressDecision:
    timestamp: str
    method: str
    target: str
    host: str
    port: int
    resolved_ip: str | None
    allowed: bool
    reason: str


@dataclass
class EgressPolicy:
    """Authoritative connection-time policy enforced by `EgressEnforcingProxy`."""

    allowed_targets: list[str]
    excluded_targets: list[str] = field(default_factory=list)
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS
    allow_private_local_lab: bool = False
    max_redirects: int = 5
    dns_resolver: DnsResolver = default_dns_resolver

    def authorize_connection(
        self,
        *,
        method: str,
        target: str,
        host: str,
        port: int,
    ) -> tuple[str | None, str]:
        """Resolve DNS now and validate host, port, scope, and every returned IP.

        Returns `(pinned_ip, "allowed")` or raises `ScopeViolationError`.
        """
        clean_host = (host or "").strip().lower().rstrip(".")
        if not clean_host:
            raise ScopeViolationError("Empty destination host.")
        if port not in self.allowed_ports:
            raise ScopeViolationError(f"Destination port {port} is not permitted by egress policy.")
        if clean_host in CLOUD_METADATA_HOSTNAMES:
            raise ScopeViolationError(f"Cloud metadata hostname blocked: {clean_host!r}")

        # Validate scope allow/exclude rules against the target URL or host
        probe_target = target if target.startswith(("http://", "https://")) else f"http://{clean_host}:{port}/"
        validate_target_for_scope(
            probe_target,
            allowed_targets=self.allowed_targets,
            excluded_targets=self.excluded_targets,
            allow_private_local_lab=self.allow_private_local_lab,
            resolve_dns=False,
        )

        # If literal IP, validate directly without DNS
        ip_literal = _parse_ip_if_literal(clean_host)
        if ip_literal is not None:
            validate_ip_policy(ip_literal, allow_private_local_lab=self.allow_private_local_lab)
            return str(ip_literal), "allowed_literal_ip"

        # Connection-time DNS resolution: inspect EVERY IP returned
        raw_ips = self.dns_resolver(clean_host, port)
        if not raw_ips:
            raise ScopeViolationError(f"DNS resolved zero addresses for {clean_host!r}.")
        validated_ips: list[str] = []
        for raw_ip in raw_ips:
            parsed = _parse_ip_if_literal(raw_ip)
            if parsed is None:
                raise ScopeViolationError(f"Invalid resolved IP {raw_ip!r} for {clean_host!r}.")
            validate_ip_policy(parsed, allow_private_local_lab=self.allow_private_local_lab)
            validated_ips.append(str(parsed))
        return validated_ips[0], "allowed_pinned_dns"


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class EgressEnforcingProxy:
    """Loopback HTTP/CONNECT proxy that enforces `EgressPolicy` at connection time."""

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        decision_sink: Callable[[EgressDecision], None] | None = None,
        connect_timeout: float = 5.0,
    ) -> None:
        self.policy = policy
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.decision_sink = decision_sink
        self.connect_timeout = connect_timeout
        self.decisions: list[EgressDecision] = []
        self._lock = threading.Lock()
        self._server: _ThreadedHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _record(self, decision: EgressDecision) -> None:
        with self._lock:
            self.decisions.append(decision)
        if self.decision_sink is not None:
            self.decision_sink(decision)

    @property
    def address(self) -> tuple[str, int]:
        if self._server is None:
            raise RuntimeError("Proxy is not started.")
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    @property
    def proxy_url(self) -> str:
        host, port = self.address
        return f"http://{host}:{port}"

    def start(self) -> str:
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return  # Suppress noisy stdout logging

            def _deny(self, code: int, msg: str) -> None:
                body = f"Sentinel Egress Blocked: {redact_text(msg)}\n".encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_CONNECT(self) -> None:  # noqa: N802
                target = self.path or ""
                if ":" in target:
                    host, port_s = target.rsplit(":", 1)
                    try:
                        port = int(port_s)
                    except ValueError:
                        self._deny(400, "Invalid CONNECT port.")
                        return
                else:
                    host, port = target, 443

                try:
                    pinned_ip, reason = proxy.policy.authorize_connection(
                        method="CONNECT",
                        target=f"https://{host}:{port}/",
                        host=host,
                        port=port,
                    )
                except ScopeViolationError as exc:
                    proxy._record(
                        EgressDecision(
                            timestamp=datetime.now(timezone.utc).isoformat(),
                            method="CONNECT",
                            target=redact_text(target),
                            host=host,
                            port=port,
                            resolved_ip=None,
                            allowed=False,
                            reason=str(exc),
                        )
                    )
                    self._deny(403, str(exc))
                    return

                assert pinned_ip is not None
                proxy._record(
                    EgressDecision(
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        method="CONNECT",
                        target=redact_text(target),
                        host=host,
                        port=port,
                        resolved_ip=pinned_ip,
                        allowed=True,
                        reason=reason,
                    )
                )
                try:
                    upstream = socket.create_connection((pinned_ip, port), timeout=proxy.connect_timeout)
                except OSError as exc:
                    self._deny(502, f"Upstream connection failed: {exc}")
                    return

                self.send_response(200, "Connection Established")
                self.end_headers()
                self._tunnel(self.connection, upstream)

            def _handle_http(self) -> None:
                parsed = urlparse(self.path)
                if parsed.scheme.lower() not in {"http"} or not parsed.hostname:
                    self._deny(400, "Unsupported proxy request scheme.")
                    return
                host = parsed.hostname
                port = parsed.port or 80

                try:
                    pinned_ip, reason = proxy.policy.authorize_connection(
                        method=self.command,
                        target=self.path,
                        host=host,
                        port=port,
                    )
                except ScopeViolationError as exc:
                    proxy._record(
                        EgressDecision(
                            timestamp=datetime.now(timezone.utc).isoformat(),
                            method=self.command,
                            target=redact_text(self.path),
                            host=host,
                            port=port,
                            resolved_ip=None,
                            allowed=False,
                            reason=str(exc),
                        )
                    )
                    self._deny(403, str(exc))
                    return

                assert pinned_ip is not None
                proxy._record(
                    EgressDecision(
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        method=self.command,
                        target=redact_text(self.path),
                        host=host,
                        port=port,
                        resolved_ip=pinned_ip,
                        allowed=True,
                        reason=reason,
                    )
                )

                # Connect strictly to the validated `pinned_ip` (never re-resolving DNS!)
                try:
                    upstream = socket.create_connection((pinned_ip, port), timeout=proxy.connect_timeout)
                except OSError as exc:
                    self._deny(502, f"Upstream connection failed: {exc}")
                    return

                try:
                    rel_path = parsed.path or "/"
                    if parsed.query:
                        rel_path = f"{rel_path}?{parsed.query}"
                    req_lines = [f"{self.command} {rel_path} HTTP/1.1"]
                    for k, v in self.headers.items():
                        if k.lower() in {"proxy-connection", "connection"}:
                            continue
                        req_lines.append(f"{k}: {v}")
                    req_lines.append("Connection: close")
                    raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1")
                    upstream.sendall(raw_req)
                    content_len = int(self.headers.get("Content-Length", "0") or "0")
                    if content_len > 0:
                        upstream.sendall(self.rfile.read(content_len))

                    # Read response and inspect any Location header for redirect policy enforcement
                    resp_buf = bytearray()
                    while True:
                        chunk = upstream.recv(8192)
                        if not chunk:
                            break
                        resp_buf.extend(chunk)
                        if len(resp_buf) > 2_097_152:
                            self._deny(502, "Upstream response exceeded proxy limit.")
                            return

                    header_end = resp_buf.find(b"\r\n\r\n")
                    if header_end != -1:
                        hdr_text = resp_buf[:header_end].decode("latin-1", errors="replace")
                        for line in hdr_text.split("\r\n")[1:]:
                            if line.lower().startswith("location:"):
                                loc = line.split(":", 1)[1].strip()
                                next_url = urljoin(self.path, loc)
                                np = urlparse(next_url)
                                nport = np.port or (443 if np.scheme.lower() == "https" else 80)
                                try:
                                    proxy.policy.authorize_connection(
                                        method="REDIRECT",
                                        target=next_url,
                                        host=np.hostname or "",
                                        port=nport,
                                    )
                                except ScopeViolationError as redir_exc:
                                    proxy._record(
                                        EgressDecision(
                                            timestamp=datetime.now(timezone.utc).isoformat(),
                                            method="REDIRECT",
                                            target=redact_text(next_url),
                                            host=np.hostname or "",
                                            port=nport,
                                            resolved_ip=None,
                                            allowed=False,
                                            reason=str(redir_exc),
                                        )
                                    )
                                    self._deny(403, f"Redirect blocked: {redir_exc}")
                                    return

                    self.connection.sendall(resp_buf)
                finally:
                    upstream.close()

            def _tunnel(self, client_sock: socket.socket, upstream: socket.socket) -> None:
                import select

                sockets = [client_sock, upstream]
                try:
                    while True:
                        r, _, _ = select.select(sockets, [], [], 5.0)
                        if not r:
                            break
                        for s in r:
                            data = s.recv(8192)
                            if not data:
                                return
                            target_sock = upstream if s is client_sock else client_sock
                            target_sock.sendall(data)
                finally:
                    upstream.close()

            do_GET = _handle_http  # noqa: N815
            do_HEAD = _handle_http  # noqa: N815
            do_POST = _handle_http  # noqa: N815
            do_PUT = _handle_http  # noqa: N815
            do_DELETE = _handle_http  # noqa: N815
            do_OPTIONS = _handle_http  # noqa: N815

        self._server = _ThreadedHTTPServer((self.bind_host, self.bind_port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.proxy_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> EgressEnforcingProxy:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()
