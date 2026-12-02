"""FastAPI application entry point."""

import logging
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from apps.api.routers import (
    agents_router,
    auth_router,
    audit_router,
    discovery_router,
    findings_router,
    health_router,
    projects_router,
    reports_router,
    scope_router,
    tools_router,
    users_router,
    wstg_router,
    internal_egress_router,
)
from database.session import AsyncSessionLocal, close_db, init_db
from database.seeds.seed_data import seed_initial_data
from packages.common.config import settings
from packages.common.logging_filter import SensitiveDataLoggingFilter
from packages.common.exceptions import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    PentesaError,
    ProjectAuthorizationExpiredError,
    ResourceNotFoundError,
    ScopeViolationError
)


from packages.common.security import KNOWN_INSECURE_KEYS


def validate_encryption_key_startup():
    """SEC-KEY-01 & SEC-PWD-01: Ensure platform fails closed against default/insecure credentials and keys."""
    env = (getattr(settings, "env", "") or os.getenv("PENTESA_ENV", "")).lower()

    # 1. Master Encryption Key check
    key = os.environ.get("PENTESA_ENCRYPTION_KEY") or getattr(settings, "encryption_key", "")
    if not key:
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: PENTESA_ENCRYPTION_KEY is not set. "
            "Pentesa refuses to start without an explicit AES-256 master encryption key."
        )

    raw_bytes = key.encode("utf-8") if isinstance(key, str) else key
    if len(raw_bytes) < 32:
        raise RuntimeError(
            f"CRITICAL SECURITY CONFIGURATION ERROR: PENTESA_ENCRYPTION_KEY must be >= 32 bytes (got {len(raw_bytes)})."
        )

    key_str = str(key).strip().lower()
    if env not in ("test",) and (
        key in KNOWN_INSECURE_KEYS or "change-in-prod" in key_str or "change-me" in key_str
    ):
        raise RuntimeError(
            "CRITICAL SECURITY CONFIGURATION ERROR: PENTESA_ENCRYPTION_KEY is set to a known repository default "
            "or insecure placeholder string. Provide a unique cryptographically generated key in non-test environments."
        )

    # 2. Strict database password, database URL, and JWT secret enforcement outside test/dev
    if env not in ("development", "test"):
        db_url = os.getenv("PENTESA_DATABASE_URL") or os.getenv("DATABASE_URL") or getattr(settings, "database_url", "")
        if not db_url:
            raise RuntimeError(
                f"CRITICAL CONFIGURATION ERROR: PENTESA_DATABASE_URL is not set in environment '{env}'. "
                "Production mode fails closed and requires an explicit PostgreSQL connection string."
            )
        if "sqlite" in db_url.lower():
            raise RuntimeError(
                f"CRITICAL CONFIGURATION ERROR: SQLite database is strictly prohibited in environment '{env}'. "
                "Production mode requires a valid PostgreSQL connection (postgresql+asyncpg://...)."
            )
        if not (db_url.startswith("postgresql+asyncpg://") or db_url.startswith("postgresql://") or db_url.startswith("postgres://")):
            raise RuntimeError(
                f"CRITICAL CONFIGURATION ERROR: Database URL in environment '{env}' is not PostgreSQL. "
                "Production mode requires a valid PostgreSQL connection (postgresql+asyncpg://...)."
            )
        insecure_passwords = ["pentesa_password", "postgres", "password", "admin", "root", "123456"]
        for bad_pwd in insecure_passwords:
            if f":{bad_pwd}@" in db_url:
                raise RuntimeError(
                    f"CRITICAL SECURITY VIOLATION: Database URL contains prohibited default password '{bad_pwd}' "
                    f"in environment '{env}'. Set a strong unique password via POSTGRES_PASSWORD."
                )

        secret = os.getenv("PENTESA_SECRET_KEY") or getattr(settings, "secret_key", "")
        if not secret or len(secret) < 32 or "change-in-production" in secret.lower() or "change-this" in secret.lower():
            raise RuntimeError(
                f"CRITICAL SECURITY VIOLATION: JWT signature secret key (PENTESA_SECRET_KEY) is missing, "
                f"shorter than 32 characters, or set to an insecure default template in environment '{env}'."
            )

    # 3. Fail-closed LLM provider validation (AGT-MOCK-01)
    llm_prov = (os.getenv("PENTESA_LLM_PROVIDER") or getattr(settings, "llm_provider", "")).strip().lower()
    if llm_prov == "mock" and env != "test":
        raise RuntimeError(
            f"CRITICAL SECURITY CONFIGURATION ERROR: PENTESA_LLM_PROVIDER='mock' is strictly restricted to PENTESA_ENV='test' "
            f"(current environment: '{env}'). In all other environments, configure an authentic LLM provider."
        )
    if not llm_prov and env not in ("test",):
        raise RuntimeError(
            f"CRITICAL SECURITY CONFIGURATION ERROR: PENTESA_LLM_PROVIDER is not configured in environment '{env}'. "
            "Explicit LLM provider configuration is required in development, staging, and production."
        )


def validate_tool_assets_startup():
    """Ensure pinned nuclei templates and ffuf wordlists are present and accessible (TOOL-ASSETS-01)."""
    from integrations.nuclei.runner import DEFAULT_NUCLEI_TEMPLATES
    from integrations.ffuf.runner import DEFAULT_FFUF_WORDLIST

    env = (getattr(settings, "env", "") or os.getenv("PENTESA_ENV", "")).lower()

    if not os.path.exists(DEFAULT_NUCLEI_TEMPLATES) or not os.path.isdir(DEFAULT_NUCLEI_TEMPLATES):
        msg = f"CRITICAL TOOL ASSET ERROR: Pinned Nuclei templates directory '{DEFAULT_NUCLEI_TEMPLATES}' not found."
        if env in ("production", "staging"):
            raise RuntimeError(msg)
        logger.warning(msg)

    if not os.path.exists(DEFAULT_FFUF_WORDLIST) or os.path.getsize(DEFAULT_FFUF_WORDLIST) == 0:
        msg = f"CRITICAL TOOL ASSET ERROR: Pinned ffuf wordlist file '{DEFAULT_FFUF_WORDLIST}' not found or empty."
        if env in ("production", "staging"):
            raise RuntimeError(msg)
        logger.warning(msg)


async def recover_interrupted_workflows(session: AsyncSession) -> int:
    """Mark any workflows and agent executions left RUNNING as FAILED on startup (NI-06 / G3)."""
    from datetime import datetime, timezone
    from sqlalchemy import select
    from database.models.agent import WorkflowExecution, AgentExecution

    now = datetime.now(timezone.utc)
    wf_stmt = select(WorkflowExecution).where(WorkflowExecution.status == "RUNNING")
    res = await session.execute(wf_stmt)
    interrupted_wfs = res.scalars().all()
    count = len(interrupted_wfs)
    for wf in interrupted_wfs:
        wf.status = "FAILED"
        wf.completed_at = now
        st_data = dict(wf.state_data or {})
        st_data["failure_reason"] = "interrupted by restart"
        st_data["error"] = "Workflow interrupted by server restart"
        wf.state_data = st_data

    agent_stmt = select(AgentExecution).where(AgentExecution.status.in_(["RUNNING", "QUEUED"]))
    agent_res = await session.execute(agent_stmt)
    interrupted_agents = agent_res.scalars().all()
    for ag in interrupted_agents:
        ag.status = "FAILED"
        ag.completed_at = now
        ag.error_message = "interrupted by restart"

    if count > 0 or interrupted_agents:
        await session.commit()
        logging.getLogger(__name__).warning(
            "Startup recovery: marked %d interrupted workflow(s) and %d agent execution(s) as FAILED (reason: interrupted by restart).",
            count,
            len(interrupted_agents),
        )
    return count


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle events: validate configuration, initialize database, and seed data."""
    # 0. Fail-closed startup security validation
    validate_encryption_key_startup()
    validate_tool_assets_startup()

    # Ensure all root and uvicorn log handlers redact sensitive credentials
    redacting_filter = SensitiveDataLoggingFilter()
    for handler in logging.root.handlers:
        handler.addFilter(redacting_filter)
    logging.getLogger("uvicorn").addFilter(redacting_filter)
    logging.getLogger("pentesa").addFilter(redacting_filter)

    await init_db()
    async with AsyncSessionLocal() as session:
        await seed_initial_data(session)
        await recover_interrupted_workflows(session)
    yield
    await close_db()


app = FastAPI(
    title="Pentesa Security Operations API",
    description="Autonomous Web Application Penetration Testing Platform API",
    version="0.1.0",
    lifespan=lifespan
)

logger = logging.getLogger(__name__)


class _UnhandledExceptionMiddleware:
    """Catch unhandled route exceptions inside CORSMiddleware so 500 responses preserve CORS headers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        response_started = False

        async def _guarded_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive, _guarded_send)
        except Exception as exc:
            logger.exception(
                "Unhandled API exception on %s %s",
                scope.get("method", "UNKNOWN"),
                scope.get("path", ""),
            )
            if response_started:
                raise
            response = JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": "INTERNAL_SERVER_ERROR",
                    "message": "An unexpected internal server error occurred.",
                    "detail": str(exc) if settings.debug else "Internal server error",
                },
            )
            await response(scope, receive, send)


# Last middleware added runs outermost: register UnhandledExceptionMiddleware first, then CORSMiddleware
app.add_middleware(_UnhandledExceptionMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

# Register Routers
app.include_router(health_router)
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(projects_router)
app.include_router(scope_router)
app.include_router(discovery_router)
app.include_router(wstg_router)
app.include_router(tools_router)
app.include_router(findings_router)
app.include_router(agents_router)
app.include_router(reports_router)
app.include_router(audit_router)
app.include_router(internal_egress_router)


# Global Exception Handlers
@app.exception_handler(ScopeViolationError)
async def scope_violation_handler(request: Request, exc: ScopeViolationError):
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={"error": "SCOPE_VIOLATION", "message": exc.message, "details": exc.details}
    )


@app.exception_handler(AuthenticationError)
async def auth_error_handler(request: Request, exc: AuthenticationError):
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={"error": "AUTHENTICATION_FAILED", "message": exc.message, "details": exc.details},
        headers={"WWW-Authenticate": "Bearer"}
    )


@app.exception_handler(AuthorizationError)
async def authorization_error_handler(request: Request, exc: AuthorizationError):
    return JSONResponse(
        status_code=status.HTTP_403_FORBIDDEN,
        content={"error": "FORBIDDEN", "message": exc.message, "details": exc.details}
    )


@app.exception_handler(ResourceNotFoundError)
async def not_found_handler(request: Request, exc: ResourceNotFoundError):
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"error": "NOT_FOUND", "message": exc.message, "details": exc.details}
    )


@app.exception_handler(ConflictError)
async def conflict_handler(request: Request, exc: ConflictError):
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"error": "CONFLICT", "message": exc.message, "details": exc.details}
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Ensure unhandled exceptions return structured JSON inside CORSMiddleware."""
    logger.exception("Unhandled API exception on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "INTERNAL_SERVER_ERROR",
            "message": "An unexpected internal server error occurred.",
            "detail": str(exc) if settings.debug else "Internal server error",
        },
    )

