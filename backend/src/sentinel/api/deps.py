"""FastAPI dependencies for DB sessions and mandatory local API auth (ADR-0003)."""

from __future__ import annotations

from collections.abc import Generator

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def get_db(request: Request) -> Generator[Session, None, None]:
    session_factory = request.app.state.session_factory
    with session_factory() as db:
        yield db


def require_local_auth(request: Request) -> str:
    """Authenticate either via B2 Bearer token (CLI) or B1 HttpOnly session cookie + CSRF (browser)."""
    settings = request.app.state.settings
    if not settings.require_local_auth:
        return "local-unauth-disabled"

    auth_mgr = request.app.state.auth_manager

    # Option B2: CLI Bearer token
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if auth_mgr.verify_cli_token(token):
            return "cli-bearer"
        raise HTTPException(status_code=401, detail="Invalid bearer token.")

    # Option B1: Browser HttpOnly session cookie + in-memory CSRF nonce on mutations
    cookie_val = request.cookies.get(auth_mgr.cookie_name)
    if cookie_val:
        session = auth_mgr.verify_session(cookie_val)
        if session is None:
            raise HTTPException(status_code=401, detail="Invalid or expired local session.")
        if request.method in _STATE_CHANGING:
            csrf_header = request.headers.get("x-sentinel-csrf")
            if not auth_mgr.verify_csrf(session, csrf_header):
                raise HTTPException(status_code=403, detail="Missing or invalid CSRF nonce.")
        return "browser-session"

    raise HTTPException(status_code=401, detail="Local API authentication required.")
