"""Strict Host, Origin, CORS, CSP, security-header, and streaming request-size ASGI middleware.

Pure ASGI implementation avoids BaseHTTPMiddleware deadlocks and enforces the configured
maximum request body size on ACTUAL bytes received (including chunked/streamed bodies
without Content-Length and spoofed/conflicting Content-Length headers).
Oversized requests are rejected with HTTP 413 BEFORE reaching downstream handlers.
"""

from __future__ import annotations

import asyncio
import json
from urllib.parse import urlparse

from starlette.types import ASGIApp, Message, Receive, Scope, Send

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (
        b"content-security-policy",
        (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        ).encode("latin-1"),
    ),
    (b"cache-control", b"no-store"),
]


class LocalApiSecurityMiddleware:
    """Defends the loopback API against DNS rebinding, CSRF/CORS abuse, and oversized payloads."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_hosts: set[str],
        allowed_origins: set[str],
        max_request_bytes: int = 1_048_576,
        body_read_timeout_seconds: float = 15.0,
    ) -> None:
        self.app = app
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allowed_origins = {o.lower().rstrip("/") for o in allowed_origins}
        self.max_request_bytes = int(max_request_bytes)
        self.body_read_timeout_seconds = float(body_read_timeout_seconds)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers_list: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        method = str(scope.get("method", "GET")).upper()

        # 1. Host header validation (DNS rebinding defense — ADR-0003 B1-T2)
        host_values = [v.decode("latin-1").strip().lower() for k, v in headers_list if k.lower() == b"host"]
        if len(host_values) != 1 or not host_values[0] or host_values[0] not in self.allowed_hosts:
            await self._send_json(send, 403, "Forbidden: invalid Host header (DNS-rebinding protection).")
            return

        # 2. Content-Length validation (reject malformed, negative, conflicting, or oversized)
        cl_values = [v.decode("latin-1").strip() for k, v in headers_list if k.lower() == b"content-length"]
        if cl_values:
            if len(set(cl_values)) > 1:
                await self._send_json(send, 400, "Conflicting Content-Length headers.")
                return
            try:
                declared_len = int(cl_values[0])
            except ValueError:
                await self._send_json(send, 400, "Invalid Content-Length header.")
                return
            if declared_len < 0:
                await self._send_json(send, 400, "Invalid negative Content-Length header.")
                return
            if declared_len > self.max_request_bytes:
                await self._send_json(send, 413, "Payload too large.")
                return

        origin_values = [v.decode("latin-1").strip().lower().rstrip("/") for k, v in headers_list if k.lower() == b"origin"]
        origin_header = origin_values[0] if origin_values else ""

        # 3. Strict CORS preflight handling (never wildcard with credentials — B1-T3)
        if method == "OPTIONS":
            if origin_header and origin_header in self.allowed_origins:
                extra_headers = [
                    (b"access-control-allow-origin", origin_header.encode("latin-1")),
                    (b"access-control-allow-credentials", b"true"),
                    (b"access-control-allow-methods", b"GET,POST,PUT,PATCH,DELETE,OPTIONS"),
                    (b"access-control-allow-headers", b"Content-Type,Authorization,X-Sentinel-CSRF"),
                    (b"vary", b"Origin"),
                ]
                await self._send_empty(send, 204, extra_headers)
                return
            await self._send_json(send, 403, "Forbidden: Origin not allowed by CORS policy.")
            return

        # 4. Origin validation on all browser-originated requests (strict — B1-T1)
        if origin_header:
            if origin_header not in self.allowed_origins:
                await self._send_json(send, 403, "Forbidden: cross-origin request rejected.")
                return
        elif method in _STATE_CHANGING_METHODS:
            referer_values = [v.decode("latin-1").strip() for k, v in headers_list if k.lower() == b"referer"]
            if referer_values and referer_values[0]:
                parsed = urlparse(referer_values[0])
                ref_origin = f"{parsed.scheme}://{parsed.netloc}".lower().rstrip("/")
                if ref_origin not in self.allowed_origins:
                    await self._send_json(send, 403, "Forbidden: cross-origin Referer rejected.")
                    return

        # 5. Enforce ACTUAL request body byte limit BEFORE invoking downstream handlers.
        # Reads incrementally up to max_request_bytes + 1 so memory stays strictly bounded
        # and oversized chunked/streamed/spoofed requests never reach route handlers.
        replay_receive = receive
        if method in _STATE_CHANGING_METHODS:
            chunks: list[bytes] = []
            total = 0
            try:
                while True:
                    message = await asyncio.wait_for(receive(), timeout=self.body_read_timeout_seconds)
                    if message["type"] == "http.disconnect":
                        return
                    body = message.get("body", b"") or b""
                    total += len(body)
                    if total > self.max_request_bytes:
                        await self._send_json(send, 413, "Payload too large.")
                        return
                    if body:
                        chunks.append(body)
                    if not message.get("more_body", False):
                        break
            except TimeoutError:
                await self._send_json(send, 408, "Request body read timed out.")
                return

            full_body = b"".join(chunks)
            sent = False

            async def _replay_receive() -> Message:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": full_body, "more_body": False}
                return {"type": "http.disconnect"}

            replay_receive = _replay_receive

        # 6. Inject security & CORS headers on downstream response
        async def _send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                resp_headers = list(message.get("headers") or [])
                existing_keys = {k.lower() for k, _ in resp_headers}
                if origin_header and origin_header in self.allowed_origins:
                    if b"access-control-allow-origin" not in existing_keys:
                        resp_headers.append((b"access-control-allow-origin", origin_header.encode("latin-1")))
                    if b"access-control-allow-credentials" not in existing_keys:
                        resp_headers.append((b"access-control-allow-credentials", b"true"))
                    if b"vary" not in existing_keys:
                        resp_headers.append((b"vary", b"Origin"))
                for hk, hv in SECURITY_HEADERS:
                    if hk not in existing_keys:
                        resp_headers.append((hk, hv))
                message = {**message, "headers": resp_headers}
            await send(message)

        await self.app(scope, replay_receive, _send_with_headers)

    async def _send_json(self, send: Send, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("latin-1")),
            *SECURITY_HEADERS,
        ]
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _send_empty(
        self,
        send: Send,
        status_code: int,
        extra_headers: list[tuple[bytes, bytes]],
    ) -> None:
        headers = [*extra_headers, *SECURITY_HEADERS]
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": b""})
