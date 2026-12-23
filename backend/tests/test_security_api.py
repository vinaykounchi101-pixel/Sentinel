"""Local API security tests mapping to ADR-0003 (B1-T1..B1-T8 & B2-T1)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel.configuration.settings import Settings
from sentinel.main import create_app


def test_unauthenticated_api_rejected(client: TestClient) -> None:
    resp = client.get("/api/v1/projects")
    assert resp.status_code == 401


def test_b1_t1_cross_origin_and_csrf_rejected(client: TestClient, app) -> None:
    # Exchange one-time code for HttpOnly cookie + CSRF nonce
    code = app.state.initial_launch_code
    ex = client.post("/api/v1/auth/local/exchange", json={"code": code})
    assert ex.status_code == 200
    csrf_nonce = ex.json()["csrf_nonce"]

    # Hostile Origin must be rejected
    bad_origin = client.post(
        "/api/v1/projects",
        json={"name": "BadOrigin"},
        headers={"Origin": "https://evil.example", "X-Sentinel-CSRF": csrf_nonce},
    )
    assert bad_origin.status_code == 403

    # Missing CSRF header on cookie-authenticated mutation must be rejected
    no_csrf = client.post("/api/v1/projects", json={"name": "NoCsrf"})
    assert no_csrf.status_code == 403

    # Valid cookie + matching CSRF header succeeds
    ok = client.post(
        "/api/v1/projects",
        json={"name": "ValidLocal"},
        headers={"X-Sentinel-CSRF": csrf_nonce, "Origin": "http://127.0.0.1:3000"},
    )
    assert ok.status_code == 201
    assert "default-src 'self'" in ok.headers.get("Content-Security-Policy", "")


def test_b1_t2_dns_rebinding_host_rejected(client: TestClient, cli_headers: dict[str, str]) -> None:
    for spoofed in ("evil.example:8000", "127.0.0.1.nip.io:8000"):
        resp = client.get("/api/v1/projects", headers={**cli_headers, "Host": spoofed})
        assert resp.status_code == 403


def test_b1_t3_cors_preflight_strict(client: TestClient) -> None:
    bad = client.options(
        "/api/v1/projects",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert bad.status_code == 403
    assert bad.headers.get("Access-Control-Allow-Origin") is None

    good = client.options(
        "/api/v1/projects",
        headers={"Origin": "http://127.0.0.1:3000", "Access-Control-Request-Method": "POST"},
    )
    assert good.status_code == 204
    assert good.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:3000"
    assert good.headers.get("Access-Control-Allow-Credentials") == "true"


def test_b1_t4_and_t5_launch_code_replay_and_concurrent_exchange_race(client: TestClient, app) -> None:
    code, _ = app.state.auth_manager.issue_launch_code()

    def _attempt(_i: int) -> int:
        return client.post("/api/v1/auth/local/exchange", json={"code": code}).status_code

    with ThreadPoolExecutor(max_workers=10) as pool:
        statuses = list(pool.map(_attempt, range(10)))

    assert statuses.count(200) == 1
    assert statuses.count(401) == 9

    # Subsequent replay fails
    replay = client.post("/api/v1/auth/local/exchange", json={"code": code})
    assert replay.status_code == 401


def test_b1_t6_multi_instance_isolation(tmp_path: Path) -> None:
    s1 = Settings(
        env="test", instance_id="inst-a", port=8101,
        data_dir=tmp_path / "d1", artifacts_dir=tmp_path / "a1",
        database_url=f"sqlite:///{(tmp_path / 'd1' / 'db.sqlite').as_posix()}",
    )
    s2 = Settings(
        env="test", instance_id="inst-b", port=8102,
        data_dir=tmp_path / "d2", artifacts_dir=tmp_path / "a2",
        database_url=f"sqlite:///{(tmp_path / 'd2' / 'db.sqlite').as_posix()}",
    )
    app1, app2 = create_app(s1), create_app(s2)
    with TestClient(app1, base_url="http://127.0.0.1:8101") as c1, TestClient(
        app2, base_url="http://127.0.0.1:8102"
    ) as c2:
        assert app1.state.auth_manager.cookie_name != app2.state.auth_manager.cookie_name
        t1 = app1.state.auth_manager.read_cli_token_from_file()
        assert c2.get("/api/v1/projects", headers={"Authorization": f"Bearer {t1}"}).status_code == 401
        code1 = app1.state.initial_launch_code
        assert c2.post("/api/v1/auth/local/exchange", json={"code": code1}).status_code == 401


def test_b1_t8_revocation_invalidates_session(client: TestClient, app) -> None:
    code, _ = app.state.auth_manager.issue_launch_code()
    ex = client.post("/api/v1/auth/local/exchange", json={"code": code})
    assert ex.status_code == 200
    csrf = ex.json()["csrf_nonce"]

    assert client.get("/api/v1/projects").status_code == 200
    rev = client.post("/api/v1/auth/local/revoke", headers={"X-Sentinel-CSRF": csrf})
    assert rev.status_code == 200
    assert rev.json()["revoked"] is True
    assert client.get("/api/v1/projects").status_code == 401


def test_b2_t1_token_file_protected(client: TestClient, app) -> None:
    token_path = app.state.auth_manager.token_path
    assert token_path.exists()
    raw_file_bytes = token_path.read_bytes()
    plaintext = app.state.auth_manager.read_cli_token_from_file()
    # Disk contents must not contain the plaintext bearer token
    assert plaintext.encode("utf-8") not in raw_file_bytes
    assert app.state.auth_manager.cli_protection_mode in {"dpapi+user_dacl", "user_dacl_only"}


def test_b1_session_restore_and_launcher_issue_restricted_to_b2(
    client: TestClient, app, cli_headers: dict[str, str]
) -> None:
    # Unauthenticated session restore fails
    assert client.get("/api/v1/auth/local/session").status_code == 401

    # B2 bearer token can mint a single-use launch code
    issued = client.post("/api/v1/auth/local/issue-launch-code", headers=cli_headers)
    assert issued.status_code == 200
    code = issued.json()["launch_code"]

    # Browser exchanges code for HttpOnly cookie
    ex = client.post("/api/v1/auth/local/exchange", json={"code": code})
    assert ex.status_code == 200
    csrf = ex.json()["csrf_nonce"]

    # Session restore succeeds with valid HttpOnly cookie and returns matching CSRF nonce
    restored = client.get("/api/v1/auth/local/session")
    assert restored.status_code == 200
    assert restored.json()["authenticated"] is True
    assert restored.json()["csrf_nonce"] == csrf

    # Browser cookie MUST NOT be allowed to mint new launch codes
    browser_mint = client.post(
        "/api/v1/auth/local/issue-launch-code",
        headers={"X-Sentinel-CSRF": csrf},
    )
    assert browser_mint.status_code == 403


def test_allowed_origins_env_comma_separated(monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_ALLOWED_ORIGINS", "http://127.0.0.1:3000, http://localhost:3000")
    s = Settings()
    assert s.allowed_origins == ["http://127.0.0.1:3000", "http://localhost:3000"]
