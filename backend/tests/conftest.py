"""Pytest fixtures providing isolated temp SQLite DB, artifact store, and FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel.configuration.settings import Settings
from sentinel.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    data_dir = tmp_path / "data"
    artifacts_dir = tmp_path / "artifacts"
    db_path = data_dir / "database" / "sentinel_test.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return Settings(
        env="test",
        instance_id="test-instance-1",
        host="127.0.0.1",
        port=8000,
        data_dir=data_dir,
        artifacts_dir=artifacts_dir,
        database_url=f"sqlite:///{db_path.as_posix()}",
        allowed_origins=["http://127.0.0.1:3000", "http://localhost:3000"],
        max_request_bytes=65_536,
        max_output_bytes=65_536,
        job_timeout_seconds=10,
        max_concurrent_jobs=2,
        launch_code_ttl_seconds=60,
        session_ttl_seconds=3600,
        require_local_auth=True,
        token_file_enabled=True,
    )


@pytest.fixture()
def app(test_settings: Settings):
    return create_app(test_settings)


@pytest.fixture()
def client(app):
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        yield c


@pytest.fixture()
def cli_headers(app) -> dict[str, str]:
    token = app.state.auth_manager.read_cli_token_from_file()
    return {"Authorization": f"Bearer {token}"}
