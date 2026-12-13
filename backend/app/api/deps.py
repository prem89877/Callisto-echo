"""Shared FastAPI dependencies."""

import logging
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.aisl.ingress import AISLIngress
from app.aisl.jailbreak import AISLChatGate
from app.auth import http_errors
from app.auth.exceptions import (
    AuthServiceUnavailableError,
    InvalidTokenError,
    TokenExpiredError,
)
from app.auth.models import AuthenticatedUser
from app.auth.supabase_client import SupabaseAuthClient, SupabaseAuthError
from app.auth.verifier import SupabaseJwtVerifier
from app.core.config import Settings
from app.core.exceptions import AppError
from app.db.rls import attach_user_context

logger = logging.getLogger("callisto.auth")


def get_settings(request: Request) -> Settings:
    """Settings attached to the running app (no module-level global)."""
    settings: Settings = request.app.state.settings
    return settings


SettingsDep = Annotated[Settings, Depends(get_settings)]


def aisl_event_sink_available(request: Request) -> bool:
    """True when AISL events can be recorded; always true under ``APP_ENV=test``.

    Outside the test environment a missing sink means security events would be dropped
    silently, so AISL-protected routes must fail closed (503) instead.
    """
    settings: Settings | None = getattr(request.app.state, "settings", None)
    if settings is not None and settings.app_env == "test":
        return True
    return getattr(request.app.state, "aisl_security_event_sink", None) is not None


def require_aisl_event_sink(request: Request) -> None:
    """Fail closed (503) when no AISL event sink exists outside the test environment."""
    if not aisl_event_sink_available(request):
        raise AppError(
            "AI security inspection is unavailable.",
            status_code=503,
            code="aisl_event_sink_unavailable",
        )


def get_aisl_ingress(request: Request) -> AISLIngress:
    """Return the app-scoped Prompt 2 ingress scanner for external content adapters."""
    require_aisl_event_sink(request)
    ingress: AISLIngress | None = getattr(request.app.state, "aisl_ingress", None)
    if ingress is None:
        raise AppError(
            "AI security inspection is unavailable.", status_code=503, code="aisl_unavailable"
        )
    return ingress


AISLIngressDep = Annotated[AISLIngress, Depends(get_aisl_ingress)]


def get_aisl_gate(request: Request) -> AISLChatGate:
    """Prompt 3 user-turn jailbreak gate; unavailable means fail closed (503)."""
    require_aisl_event_sink(request)
    gate: AISLChatGate | None = getattr(request.app.state, "aisl_gate", None)
    if gate is None:
        raise AppError(
            "AI security inspection is unavailable.", status_code=503, code="aisl_unavailable"
        )
    return gate


AISLGateDep = Annotated[AISLChatGate, Depends(get_aisl_gate)]


def get_db_engine(request: Request) -> AsyncEngine | None:
    """The app's engine, or ``None`` when DATABASE_URL is not configured."""
    engine: AsyncEngine | None = request.app.state.db_engine
    return engine


DbEngineDep = Annotated[AsyncEngine | None, Depends(get_db_engine)]


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield one session per request and always close it (releasing the connection).

    Nothing is committed automatically: uncommitted work is rolled back on close.
    """
    factory = request.app.state.db_session_factory
    if factory is None:
        raise AppError(
            "The database is not configured.",
            status_code=503,
            code="database_not_configured",
        )
    async with factory() as session:
        yield session


DbSessionDep = Annotated[AsyncSession, Depends(get_db_session)]


# --- Authentication (Phase 2.3) ---------------------------------------------------------

# auto_error=False: a missing/malformed Authorization header becomes our own consistent
# 401 envelope instead of FastAPI's default response.
bearer_scheme = HTTPBearer(auto_error=False, description="Supabase access token (JWT).")


def get_token_verifier(request: Request) -> SupabaseJwtVerifier | None:
    verifier: SupabaseJwtVerifier | None = request.app.state.token_verifier
    return verifier


def get_supabase_auth_client(request: Request) -> SupabaseAuthClient | None:
    client: SupabaseAuthClient | None = request.app.state.supabase_auth
    return client


TokenVerifierDep = Annotated[SupabaseJwtVerifier | None, Depends(get_token_verifier)]
SupabaseAuthDep = Annotated[SupabaseAuthClient | None, Depends(get_supabase_auth_client)]


def get_access_token(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> str:
    """The raw bearer token, or 401. The token is *not* verified here."""
    if credentials is None or not credentials.credentials.strip():
        raise http_errors.not_authenticated()
    return credentials.credentials.strip()


AccessTokenDep = Annotated[str, Depends(get_access_token)]


async def get_current_user(
    token: AccessTokenDep,
    verifier: TokenVerifierDep,
    auth_client: SupabaseAuthDep,
    settings: SettingsDep,
) -> AuthenticatedUser:
    """Verify the bearer token and return the identity it proves.

    Use ``CurrentUserDep`` on every protected route. The user ID always comes from the
    verified token, never from the request body, query string or any other header.
    """
    if verifier is None:
        raise http_errors.auth_not_configured()

    try:
        # Verification is CPU-bound and a JWKS cache miss does blocking network I/O.
        user = await run_in_threadpool(verifier.verify, token)
    except TokenExpiredError:
        logger.info("Rejected access token: expired")
        raise http_errors.token_expired() from None
    except InvalidTokenError as exc:
        logger.info("Rejected access token: %s", exc.reason)
        raise http_errors.invalid_token() from None
    except AuthServiceUnavailableError:
        raise http_errors.auth_unavailable() from None

    if settings.auth_verify_session_remote:
        if auth_client is None:
            raise http_errors.auth_not_configured()
        try:
            active = await auth_client.is_session_active(token)
        except SupabaseAuthError:
            raise http_errors.auth_unavailable() from None
        if not active:
            logger.info("Rejected access token: session no longer active")
            raise http_errors.invalid_token()

    return user


CurrentUserDep = Annotated[AuthenticatedUser, Depends(get_current_user)]


async def get_sensitive_user(
    token: AccessTokenDep,
    user: CurrentUserDep,
    auth_client: SupabaseAuthDep,
) -> AuthenticatedUser:
    """Like ``CurrentUserDep`` but ALWAYS confirms with Supabase that the session is alive.

    Use it for destructive or sensitive operations, so a revoked session cannot act until its
    JWT expires, whatever ``AUTH_VERIFY_SESSION_REMOTE`` says. Fails closed when the Supabase
    Auth client is unavailable.
    """
    if auth_client is None:
        raise http_errors.auth_not_configured()
    try:
        session_user = await auth_client.get_session_user(token)
    except SupabaseAuthError:
        raise http_errors.auth_unavailable() from None
    if session_user is None:
        logger.info("Rejected sensitive operation: session no longer active")
        raise http_errors.invalid_token()
    # Supabase access tokens carry no email-confirmation claim. Supabase's own answer for
    # this very token is the trusted source; ``user_metadata`` is user-editable, never used.
    if (
        not user.email_verified
        and session_user.get("id") == str(user.id)
        and session_user.get("email_confirmed_at")
    ):
        user = user.model_copy(update={"email_verified": True})
    return user


SensitiveUserDep = Annotated[AuthenticatedUser, Depends(get_sensitive_user)]


# --- User-scoped database session (AASF Prompt 2) -----------------------------------------


async def get_user_db_session(
    request: Request, user: CurrentUserDep
) -> AsyncIterator[AsyncSession]:
    """A session whose transactions run as the authenticated user, so PostgreSQL RLS applies.

    The user is authenticated first (``CurrentUserDep``), then bound to the session before
    anything is executed. Nothing is committed automatically.
    """
    factory = request.app.state.db_session_factory
    if factory is None:
        raise AppError(
            "The database is not configured.",
            status_code=503,
            code="database_not_configured",
        )
    async with factory() as session:
        attach_user_context(session, user.id)
        yield session


UserDbSessionDep = Annotated[AsyncSession, Depends(get_user_db_session)]


async def get_optional_user_db_session(
    request: Request, user: CurrentUserDep
) -> AsyncIterator[AsyncSession | None]:
    """Optional RLS-bound session for operations (logout) that must remain available
    when the application database is not configured. A revoked upstream session still
    makes any remaining verification window unusable.
    """
    factory = request.app.state.db_session_factory
    if factory is None:
        yield None
        return
    async with factory() as session:
        attach_user_context(session, user.id)
        yield session


OptionalUserDbSessionDep = Annotated[AsyncSession | None, Depends(get_optional_user_db_session)]
