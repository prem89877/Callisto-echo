"""System-level information (health and API metadata)."""

from sqlalchemy.ext.asyncio import AsyncEngine

from app import API_VERSION, __version__
from app.core.config import Settings
from app.db.health import check_database
from app.schemas.health import ComponentStatus, DatabaseStatus, HealthResponse, ReadinessResponse
from app.schemas.info import ApiInfoResponse
from app.utils.clock import utc_now

API_DESCRIPTION = "India-focused autonomous AI action platform API."


def build_health(settings: Settings) -> HealthResponse:
    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        version=__version__,
        api_version=API_VERSION,
        environment=settings.app_env,
        timestamp=utc_now(),
    )


async def build_readiness(settings: Settings, engine: AsyncEngine | None) -> ReadinessResponse:
    """Readiness is ``ready`` only if the database connection test actually succeeded."""
    result = await check_database(engine, settings.db_connect_timeout)
    return ReadinessResponse(
        status="ready" if result.status == "ok" else "not_ready",
        application=ComponentStatus(status="ok"),
        database=DatabaseStatus(
            status=result.status, latency_ms=result.latency_ms, reason=result.reason
        ),
        timestamp=utc_now(),
    )


def build_api_info(settings: Settings) -> ApiInfoResponse:
    return ApiInfoResponse(
        name=settings.app_name,
        description=API_DESCRIPTION,
        version=__version__,
        api_version=API_VERSION,
        environment=settings.app_env,
        health_url=f"{settings.api_v1_prefix}/health",
        docs_url=settings.docs_url,
        redoc_url=settings.redoc_url,
        openapi_url=settings.openapi_url,
    )
