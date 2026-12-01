"""Health endpoints: liveness and readiness are deliberately separate."""

from fastapi import APIRouter, Response, status

from app.api.deps import DbEngineDep, SettingsDep
from app.schemas.health import HealthResponse, ReadinessResponse
from app.services.system import build_health, build_readiness

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Liveness check",
    description=(
        "Reports that the application process is running. Never touches the database, "
        "so a database outage does not make the app look dead."
    ),
)
async def health(settings: SettingsDep) -> HealthResponse:
    return build_health(settings)


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    summary="Readiness check",
    description=(
        "Runs a real connection test against the database. Returns 200 only when it "
        "succeeds, otherwise 503 with the database status."
    ),
    responses={503: {"model": ReadinessResponse, "description": "Not ready."}},
)
async def readiness(
    response: Response, settings: SettingsDep, engine: DbEngineDep
) -> ReadinessResponse:
    result = await build_readiness(settings, engine)
    if result.status != "ready":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return result
