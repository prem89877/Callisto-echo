"""Application startup/shutdown lifecycle."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app import __version__
from app.aisl.agent_transport import build_agent_transport
from app.aisl.provenance_store_pg import PostgresProvenanceStore
from app.aisl.runtime import build_aisl_ingress, build_provenance_verifier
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

    # mTLS agent transport (G6): disabled by default. When enabled, every problem (missing/expired
    # certificate material, no injected agent identities or AASF verifier) stops startup here.
    agent_transport = None
    if settings.aisl_agent_transport_enabled:
        state = app.state
        agent_transport = build_agent_transport(
            settings,
            identities=getattr(state, "aisl_agent_identities", None),
            capability_verifier=getattr(state, "aisl_agent_capability_verifier", None),
            handler=getattr(state, "aisl_agent_handler", None),
            replay_store=getattr(state, "aisl_agent_replay_store", None),
        )
    app.state.aisl_agent_transport = None

    engine = None
    # Placeholders from create_app, restored on shutdown (None in production, in-memory otherwise).
    prior_provenance = (
        getattr(app.state, "aisl_provenance_store", None),
        getattr(app.state, "aisl_provenance_verifier", None),
        getattr(app.state, "aisl_external_ingress", None),
    )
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
        # Shared provenance store (G5): same on every worker and across restarts. Needs the
        # PostgreSQL function; on another dialect (SQLite tests) the create_app placeholder stays
        # (None in production, so memory writes answer 503 provenance_unavailable).
        if engine.dialect.name == "postgresql":
            keyring = settings.provenance_keyring
            provenance_store = PostgresProvenanceStore(
                app.state.db_session_factory,
                ttl_seconds=settings.aisl_provenance_ttl_seconds,
                max_per_owner=settings.aisl_provenance_max_per_owner,
            )
            app.state.aisl_provenance_store = provenance_store
            app.state.aisl_provenance_verifier = build_provenance_verifier(
                keyring, provenance_store
            )
            external = build_aisl_ingress(
                jailbreak_aware=True, keyring=keyring, provenance_store=provenance_store
            )
            external.orchestrator.event_sink = event_sink
            app.state.aisl_external_ingress = external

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
        if agent_transport is not None:
            await agent_transport.start()
            app.state.aisl_agent_transport = agent_transport
            logger.info("Agent mTLS transport listening on port %d", agent_transport.port)
        yield
    finally:
        if agent_transport is not None:
            await agent_transport.stop()
            app.state.aisl_agent_transport = None
        if auth_client is not None:
            await auth_client.aclose()
            app.state.supabase_auth = None
        if engine is not None:
            await engine.dispose()
            app.state.db_engine = None
            app.state.db_session_factory = None
            app.state.aisl_security_event_sink = None
            (
                app.state.aisl_provenance_store,
                app.state.aisl_provenance_verifier,
                app.state.aisl_external_ingress,
            ) = prior_provenance
            logger.info("Database engine disposed")
        logger.info("Shutting down %s", settings.app_name)
