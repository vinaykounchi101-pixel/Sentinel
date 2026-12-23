"""Typed application settings with safe local-first defaults."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for Sentinel control plane.

    All defaults are local-first, loopback-only, telemetry-free, and forbid
    execution of real external scanner binaries in Stage 1.
    """

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["local", "test", "self-hosted"] = "local"
    instance_id: str = Field(default="default-local", pattern=r"^[a-zA-Z0-9_-]{3,64}$")
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    # Storage paths (configurable away from C: drive)
    data_dir: Path = Path("data")
    artifacts_dir: Path = Path("artifacts")
    database_url: str = "sqlite:///data/database/sentinel.db"

    # Logging & privacy
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    telemetry_enabled: bool = False

    # Hard Stage 1 safety boundary
    allow_real_scanners: bool = False

    # Resource limits
    max_request_bytes: int = Field(default=1_048_576, ge=4096, le=10_485_760)
    max_output_bytes: int = Field(default=2_097_152, ge=4096, le=52_428_800)
    job_timeout_seconds: int = Field(default=60, ge=1, le=3600)
    max_concurrent_jobs: int = Field(default=2, ge=1, le=8)

    # Local API security (ADR-0003)
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://127.0.0.1:3000", "http://localhost:3000"]
    )
    launch_code_ttl_seconds: int = Field(default=60, ge=10, le=300)
    session_ttl_seconds: int = Field(default=28_800, ge=60, le=86_400)
    require_local_auth: bool = True
    token_file_enabled: bool = True

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def parse_origins(cls, value: object) -> list[str]:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                import json

                loaded = json.loads(stripped)
                return [str(item).strip() for item in loaded if str(item).strip()]
            return [item.strip() for item in stripped.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        return ["http://127.0.0.1:3000", "http://localhost:3000"]

    @field_validator("telemetry_enabled")
    @classmethod
    def enforce_no_telemetry(cls, value: bool) -> bool:
        if value:
            raise ValueError("Telemetry is disabled by policy in Sentinel Stage 1.")
        return False

    @field_validator("allow_real_scanners")
    @classmethod
    def enforce_no_real_scanners_stage1(cls, value: bool) -> bool:
        if value:
            raise ValueError(
                "Real scanner execution is forbidden in Stage 1 (mock adapters only)."
            )
        return False

    @property
    def temp_workspace_root(self) -> Path:
        return self.data_dir / "temporary" / "jobs"

    @property
    def redacted_artifacts_root(self) -> Path:
        return self.artifacts_dir / "redacted_original"

    @property
    def runtime_token_path(self) -> Path:
        return self.data_dir / "instances" / self.instance_id / "runtime.token"

    def ensure_directories(self) -> None:
        (self.data_dir / "database").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "logs").mkdir(parents=True, exist_ok=True)
        self.temp_workspace_root.mkdir(parents=True, exist_ok=True)
        self.redacted_artifacts_root.mkdir(parents=True, exist_ok=True)
        (self.artifacts_dir / "reports").mkdir(parents=True, exist_ok=True)
        self.runtime_token_path.parent.mkdir(parents=True, exist_ok=True)

    def is_loopback_host(self) -> bool:
        return self.host in {"127.0.0.1", "::1", "localhost"}
