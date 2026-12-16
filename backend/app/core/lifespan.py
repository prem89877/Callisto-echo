"""Application startup/shutdown lifecycle."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app import __version__
from app.aisl.security_monitoring import PostgresAISLEventSink
from app.auth.supabase_client import SupabaseAuthClient
from app.db.engine import create_engine
from app.db.session import create_session_factory
from app.neia.flags import assert_safe_neia_flags

logger = logging.getLogger("callisto.lifecycle")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Run startup logic before ``yield`` and shutdown logic after it.

    The engine is created here but does not connect: the app starts even when the
    database is down, and ``/health/ready`` reports the real state.
    """
    settings = app.state.settings
    logger.info("Starting %s v%s (env=%s)", settings.app_name, __version__, settings.app_env)
    # NEIA dev flags (no capability gate, legacy approvals, no sandbox, private hosts) must never
    # reach production: refuse to start, before anything is opened.
    assert_safe_neia_flags(production=settings.is_production)

    engine = None
    if settings.database_configured:
        engine = create_engine(settings)
        app.state.db_engine = engine
        app.state.db_session_factory = create_session_factory(engine)
        event_sink = PostgresAISLEventSink(app.state.db_session_factory)
        app.state.aisl_security_event_sink = event_sink
        for ingress_name in ("aisl_ingress", "aisl_external_ingress"):
            ingress = getattr(app.state, ingress_name, None)
            if ingress is not None:
                ingress.orchestrator.event_sink = event_sink
        gate = getattr(app.state, "aisl_gate", None)
        if gate is not None:
            gate.event_sink = event_sink
        logger.info("Database engine ready: %s", settings.database_url_safe)
    else:
        logger.warning("DATABASE_URL is not set; database features are unavailable.")

    auth_client: SupabaseAuthClient | None = None
    anon_key = settings.supabase_anon_key
    if settings.auth_api_configured and anon_key is not None:
        auth_client = SupabaseAuthClient(
            settings.supabase_auth_base_url or "",
            anon_key.get_secret_value(),
            timeout=settings.supabase_http_timeout,
        )
        app.state.supabase_auth = auth_client
        logger.info("Supabase Auth API client ready: %s", settings.supabase_auth_base_url)
    else:
        logger.warning(
            "SUPABASE_URL / SUPABASE_ANON_KEY not set; signup and login are unavailable."
        )
    if app.state.token_verifier is None:
        logger.warning("Supabase JWT verification is not configured; protected routes return 503.")

    try:
        yield
    finally:
        if auth_client is not None:
            await auth_client.aclose()
            app.state.supabase_auth = None
        if engine is not None:
            await engine.dispose()
            app.state.db_engine = None
            app.state.db_session_factory = None
            app.state.aisl_security_event_sink = None
            logger.info("Database engine disposed")
        logger.info("Shutting down %s", settings.app_name)
