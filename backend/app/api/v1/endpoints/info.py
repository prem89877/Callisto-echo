"""API information endpoint."""

from fastapi import APIRouter

from app.api.deps import SettingsDep
from app.schemas.info import ApiInfoResponse
from app.services.system import build_api_info

router = APIRouter(tags=["info"])


@router.get(
    "/",
    response_model=ApiInfoResponse,
    summary="API information",
    description="Basic metadata about this API and where to find its documentation.",
)
async def api_info(settings: SettingsDep) -> ApiInfoResponse:
    return build_api_info(settings)
