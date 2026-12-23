"""Strict Host, Origin, CORS, CSP, security-header, and request-size middleware."""

from __future__ import annotations

from urllib.parse import urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    ),
    "Cache-Control": "no-store",
}


class LocalApiSecurityMiddleware(BaseHTTPMiddleware):
    """Defends the loopback API against DNS rebinding, CSRF/CORS abuse, and oversized payloads."""

    def __init__(
        self,
        app,
        *,
        allowed_hosts: set[str],
        allowed_origins: set[str],
        max_request_bytes: int = 1_048_576,
    ) -> None:
        super().__init__(app)
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allowed_origins = {o.lower().rstrip("/") for o in allowed_origins}
        self.max_request_bytes = max_request_bytes

    async def dispatch(self, request: Request, call_next) -> Response:
        # 1. Host header validation (DNS rebinding defense — ADR-0003 B1-T2)
        host_header = (request.headers.get("host") or "").strip().lower()
        if not host_header or host_header not in self.allowed_hosts:
            return self._deny(403, "Forbidden: invalid Host header (DNS-rebinding protection).")

        # 2. Request size limit check
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_request_bytes:
                    return self._deny(413, "Payload too large.")
            except ValueError:
                return self._deny(400, "Invalid Content-Length header.")

        origin_header = (request.headers.get("origin") or "").strip().lower().rstrip("/")

        # 3. Strict CORS preflight handling (never wildcard with credentials — B1-T3)
        if request.method == "OPTIONS":
            if origin_header and origin_header in self.allowed_origins:
                resp = Response(status_code=204)
                resp.headers["Access-Control-Allow-Origin"] = origin_header
                resp.headers["Access-Control-Allow-Credentials"] = "true"
                resp.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,PATCH,DELETE,OPTIONS"
                resp.headers["Access-Control-Allow-Headers"] = (
                    "Content-Type,Authorization,X-Sentinel-CSRF"
                )
                resp.headers["Vary"] = "Origin"
                return self._apply_headers(resp)
            return self._deny(403, "Forbidden: Origin not allowed by CORS policy.")

        # 4. Origin validation on all browser-originated requests (strict — B1-T1)
        if origin_header:
            if origin_header not in self.allowed_origins:
                return self._deny(403, "Forbidden: cross-origin request rejected.")
        elif request.method in _STATE_CHANGING_METHODS:
            # Verify non-browser clients aren't spoofing via Referer from an untrusted origin
            referer = (request.headers.get("referer") or "").strip()
            if referer:
                parsed = urlparse(referer)
                ref_origin = f"{parsed.scheme}://{parsed.netloc}".lower().rstrip("/")
                if ref_origin not in self.allowed_origins:
                    return self._deny(403, "Forbidden: cross-origin Referer rejected.")

        response = await call_next(request)
        if origin_header and origin_header in self.allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin_header
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Vary"] = "Origin"
        return self._apply_headers(response)

    def _deny(self, status_code: int, detail: str) -> JSONResponse:
        return self._apply_headers(JSONResponse(status_code=status_code, content={"detail": detail}))

    @staticmethod
    def _apply_headers(response: Response) -> Response:
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response
