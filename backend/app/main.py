"""Application entry point.

Run with:  uvicorn app.main:app --reload --port 8000
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.aisl.aasf_adapter import AISLAASFProvider
from app.aisl.provenance_verifier import InMemoryProvenanceStore
from app.aisl.runtime import build_aisl_gate, build_aisl_ingress, build_provenance_verifier
from app.api.v1.router import api_router
from app.auth.service import build_token_verifier
from app.core.config import Settings, load_settings
from app.core.exceptions import register_exception_handlers
from app.core.lifespan import lifespan
from app.core.logging_config import configure_logging
from app.middleware.request_context import REQUEST_ID_HEADER, RequestContextMiddleware
from app.schemas.common import ErrorResponse
from app.services.system import API_DESCRIPTION
from app.umcs.vault_service import configure_vault

OPENAPI_TAGS = [
    {"name": "info", "description": "API metadata."},
    {"name": "health", "description": "Service health."},
    {"name": "umcs", "description": "Owner-scoped memory and conversation context."},
    {"name": "auth", "description": "Supabase Auth: signup, login, logout and current user."},
    {
        "name": "browser-profiles",
        "description": "Local Browser profile metadata and lifecycle (never cookies).",
    },
]

CORS_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
CORS_HEADERS = ["Accept", "Authorization", "Content-Type", REQUEST_ID_HEADER]


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory. Pass ``settings`` explicitly in tests."""
    settings = settings or load_settings()
    configure_logging(settings)

    # NOTE: ``debug`` is deliberately not passed to FastAPI; Starlette's debug mode
    # renders tracebacks to clients.
    app = FastAPI(
        title=settings.app_name,
        description=API_DESCRIPTION,
        version=__version__,
        openapi_tags=OPENAPI_TAGS,
        openapi_url=settings.openapi_url,
        docs_url=settings.docs_url,
        redoc_url=settings.redoc_url,
        lifespan=lifespan,
    )
    app.state.settings = settings
    configure_vault(enabled=settings.umcs_vault_enabled)
    app.state.db_engine = None  # set by the lifespan when DATABASE_URL is configured
    app.state.db_session_factory = None
    app.state.aisl_security_event_sink = None
    app.state.aasf_admin_policy_provider = None
    app.state.aisl_incident_adapters = None
    # Verifier is built eagerly (it does no I/O); the Supabase Auth HTTP client is created
    # by the lifespan because it needs an event loop to be closed cleanly.
    app.state.token_verifier = build_token_verifier(settings)
    app.state.supabase_auth = None
    # Inject a trusted AISL adapter during deployment; fail closed otherwise.
    app.state.aasf_aisl_provider = None
    # Prompt 2: deterministic AISL ingress is available to source adapters/routes.
    # It emits security signals only; AASF remains the authorization authority.
    app.state.aisl_ingress = build_aisl_ingress()
    app.state.aasf_aisl_provider = AISLAASFProvider(app.state.aisl_ingress)
    # Prompt 3: jailbreak-aware ingress for external content + user-turn chat gate.
    # Provenance is signed at ingress (key ring from AISL_PROVENANCE_SIGNING_KEY[_PREVIOUS],
    # required in production) and verified downstream through app.state.aisl_provenance_verifier.
    keyring = settings.provenance_keyring
    # Production never uses the per-process in-memory store (records vanish on restart/other
    # workers): the store stays unavailable (None -> 503 provenance_unavailable) until the lifespan
    # attaches the shared PostgreSQL store. Non-production keeps the in-memory default.
    provenance_store = None if settings.is_production else InMemoryProvenanceStore()
    # Explicit injection points for the mTLS agent transport (G6). None until the real integration
    # provides them; with AISL_AGENT_TRANSPORT_ENABLED=true the app then refuses to start.
    app.state.aisl_agent_identities = None
    app.state.aisl_agent_capability_verifier = None
    app.state.aisl_agent_handler = None
    app.state.aisl_agent_replay_store = None
    app.state.aisl_provenance_store = provenance_store
    app.state.aisl_provenance_verifier = (
        build_provenance_verifier(keyring, provenance_store)
        if provenance_store is not None
        else None
    )
    app.state.aisl_external_ingress = build_aisl_ingress(
        jailbreak_aware=True, keyring=keyring, provenance_store=provenance_store
    )
    app.state.aisl_gate = build_aisl_gate()

    register_exception_handlers(app)

    # Middleware added last is outermost: CORS wraps RequestContext so that even
    # generated 500 responses carry CORS headers.
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=settings.cors_allow_credentials,
        allow_methods=CORS_METHODS,
        allow_headers=CORS_HEADERS,
        expose_headers=[REQUEST_ID_HEADER],
        max_age=600,
    )

    app.include_router(
        api_router,
        prefix=settings.api_v1_prefix,
        responses={500: {"model": ErrorResponse, "description": "Unexpected server error."}},
    )
    return app


app = create_app()
