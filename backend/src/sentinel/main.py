"""Sentinel FastAPI control-plane entrypoint (Stage 1 foundation)."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from sentinel import __version__
from sentinel.api.routes import router
from sentinel.application.services import seed_default_profiles
from sentinel.configuration.settings import Settings
from sentinel.infrastructure.artifacts import ArtifactStore
from sentinel.infrastructure.database import Base, create_db_engine, create_session_factory
from sentinel.observability.logging import configure_logging, get_logger
from sentinel.security.gates import Stage3GateRegistry
from sentinel.security.local_api import LocalAuthManager
from sentinel.security.middleware import LocalApiSecurityMiddleware
from sentinel.security.redaction import redact_exception_message
from sentinel.workers.supervisor import WorkerSupervisor

logger = get_logger("main")


def create_app(settings: Settings | None = None, *, extra_allowed_hosts: set[str] | None = None) -> FastAPI:
    cfg = settings or Settings()
    configure_logging(cfg.log_level)
    cfg.ensure_directories()

    if not cfg.is_loopback_host() and cfg.env == "local":
        raise RuntimeError("Local mode refuses non-loopback host binding (SRS-NFR-SEC-001).")

    engine = create_db_engine(cfg.database_url)
    session_factory = create_session_factory(engine)
    artifact_store = ArtifactStore(
        artifacts_root=cfg.redacted_artifacts_root,
        temp_root=cfg.temp_workspace_root,
        max_output_bytes=cfg.max_output_bytes,
    )
    auth_manager = LocalAuthManager(
        instance_id=cfg.instance_id,
        port=cfg.port,
        token_path=cfg.runtime_token_path,
        launch_code_ttl_seconds=cfg.launch_code_ttl_seconds,
        session_ttl_seconds=cfg.session_ttl_seconds,
        token_file_enabled=cfg.token_file_enabled,
    )
    supervisor = WorkerSupervisor(
        session_factory=session_factory,
        artifact_store=artifact_store,
        max_concurrent_jobs=cfg.max_concurrent_jobs,
        default_timeout_seconds=cfg.job_timeout_seconds,
        max_output_bytes=cfg.max_output_bytes,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        Base.metadata.create_all(bind=engine)
        with session_factory() as db:
            supervisor.seed_adapters_in_db(db)
            seed_default_profiles(db)
        recovery = supervisor.recover_on_startup()
        if cfg.require_local_auth:
            auth_manager.initialize_cli_token()
            launch_code, _ = auth_manager.issue_launch_code()
            _app.state.initial_launch_code = launch_code
            logger.info(
                "Sentinel local API initialized (ADR-0003)",
                extra={
                    "structured": {
                        "instance_id": cfg.instance_id,
                        "port": cfg.port,
                        "cli_protection": auth_manager.cli_protection_mode,
                        "recovery": recovery,
                        "note": "Launch code & CLI token are NOT logged.",
                    }
                },
            )
        yield
        supervisor.shutdown(timeout_seconds=5.0)
        auth_manager.revoke_all()
        engine.dispose()

    app = FastAPI(
        title="Sentinel Core API",
        version=__version__,
        description=(
            "Sentinel Stage 1 modular monolith control plane (mock adapters only). "
            "No real scanner binaries are enabled in this stage."
        ),
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.artifact_store = artifact_store
    app.state.auth_manager = auth_manager
    app.state.supervisor = supervisor
    app.state.gate_registry = Stage3GateRegistry()

    allowed_hosts = {
        f"127.0.0.1:{cfg.port}",
        f"localhost:{cfg.port}",
        f"[::1]:{cfg.port}",
        "127.0.0.1",
        "localhost",
    }
    if extra_allowed_hosts:
        allowed_hosts.update(extra_allowed_hosts)

    app.add_middleware(
        LocalApiSecurityMiddleware,
        allowed_hosts=allowed_hosts,
        allowed_origins=set(cfg.allowed_origins),
        max_request_bytes=cfg.max_request_bytes,
    )

    @app.exception_handler(Exception)
    async def safe_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        safe_msg = redact_exception_message(exc)
        logger.error("Unhandled API exception", extra={"structured": {"error": safe_msg}})
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    app.include_router(router)
    return app


app = create_app()
