"""Local Browser profile metadata and lifecycle (AASF A1).

The profile itself (cookies, storage, login state) never reaches the server. These routes
only record who owns which local profile and whether it may be used. Every query is
restricted to the authenticated user and the database session runs under RLS as that user.
Missing and foreign records both answer 404, so existence is not revealed.

Successful changes stage their audit row in the same transaction (committed together, so a
failed audit write means no change). Denied attempts are audited in a separate transaction.
"""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Final, Literal

from fastapi import APIRouter, Depends, Path, Request, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUserDep, SensitiveUserDep, UserDbSessionDep
from app.core.exceptions import AppError
from app.db.models.user_data import BrowserProfile
from app.schemas.browser_profiles import (
    BrowserProfileActionResponse,
    BrowserProfileCreate,
    BrowserProfileOut,
    ReauthRequest,
)
from app.schemas.common import ErrorResponse
from app.security import audit
from app.security.local_browser_policy import (
    BrowserProfileStatus,
    InvalidTransitionError,
    ReauthReason,
    require_transition,
)
from app.security.ownership import get_owned, owned_select

RESOURCE: Final = "browser_profile"


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


router = APIRouter(
    prefix="/browser-profiles", tags=["browser-profiles"], dependencies=[Depends(_no_store)]
)

_ERRORS: Final[dict[int | str, dict[str, Any]]] = {
    401: {"model": ErrorResponse, "description": "Missing, invalid or expired access token."},
    404: {"model": ErrorResponse, "description": "No such browser profile for this user."},
    409: {"model": ErrorResponse, "description": "Not allowed in the current state."},
}
ProfileId = Annotated[uuid.UUID, Path(description="Browser profile ID.")]
LocalAction = Literal["none", "close_session", "wipe_local_session"]


def _factory(request: Request):  # type: ignore[no-untyped-def]
    return request.app.state.db_session_factory


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


async def _owned_or_404(
    request: Request,
    session: AsyncSession,
    user_id: uuid.UUID,
    profile_id: uuid.UUID,
    action: str,
) -> BrowserProfile:
    profile = await get_owned(session, BrowserProfile, profile_id, user_id)
    if profile is None:
        await audit.record_access(
            _factory(request),
            user_id=user_id,
            action=action,
            resource_type=RESOURCE,
            resource_id=profile_id,
            outcome="denied",
            request_id=_request_id(request),
        )
        raise AppError("Browser profile not found.", status_code=404, code="not_found")
    return profile


def _move(profile: BrowserProfile, target: BrowserProfileStatus) -> None:
    try:
        require_transition(BrowserProfileStatus(profile.status), target)
    except InvalidTransitionError:
        raise AppError(
            "This action is not allowed for the profile's current state.",
            status_code=409,
            code="invalid_state",
        ) from None
    profile.status = target.value


async def _finish(
    request: Request,
    session: AsyncSession,
    user_id: uuid.UUID,
    profile: BrowserProfile,
    action: str,
) -> None:
    audit.stage(
        session,
        user_id=user_id,
        action=action,
        resource_type=RESOURCE,
        resource_id=profile.id,
        outcome="success",
        request_id=_request_id(request),
    )
    await session.commit()


@router.post(
    "",
    response_model=BrowserProfileOut,
    status_code=status.HTTP_201_CREATED,
    summary="Register a local browser profile",
    description=(
        "Registers metadata only. The profile is created as `needs_reauth`: the user must log "
        "in manually in the Native Browser. Cookies, storage, passwords and OTP codes are "
        "rejected (422)."
    ),
    responses=_ERRORS,
)
async def create_profile(
    body: BrowserProfileCreate,
    request: Request,
    user: CurrentUserDep,
    session: UserDbSessionDep,
) -> BrowserProfile:
    profile = BrowserProfile(
        user_id=user.id,
        device_id=body.device_id,
        label=body.label,
        site_domain=body.site_domain,
        status=BrowserProfileStatus.NEEDS_REAUTH.value,
        reauth_reason=ReauthReason.INITIAL_LOGIN.value,
    )
    session.add(profile)
    try:
        await session.flush()
    except IntegrityError:
        raise AppError(
            "This browser profile is already registered.",
            status_code=409,
            code="already_registered",
        ) from None
    await session.refresh(profile)
    await _finish(request, session, user.id, profile, "browser_profile.create")
    return profile


@router.get(
    "",
    response_model=list[BrowserProfileOut],
    summary="List my browser profiles",
    responses={401: _ERRORS[401]},
)
async def list_profiles(user: CurrentUserDep, session: UserDbSessionDep) -> list[BrowserProfile]:
    result = await session.execute(
        owned_select(BrowserProfile, user.id).order_by(
            BrowserProfile.created_at, BrowserProfile.id
        )
    )
    return list(result.scalars().all())


@router.get(
    "/{profile_id}",
    response_model=BrowserProfileOut,
    summary="Get one of my browser profiles",
    responses=_ERRORS,
)
async def get_profile(
    profile_id: ProfileId, request: Request, user: CurrentUserDep, session: UserDbSessionDep
) -> BrowserProfile:
    return await _owned_or_404(request, session, user.id, profile_id, "browser_profile.read")


@router.post(
    "/{profile_id}/reauth",
    response_model=BrowserProfileOut,
    summary="Mark a profile as needing re-authentication",
    description=(
        "Used when a website revoked the session, browser data was cleared, the device or "
        "browser binding changed, fresh verification is needed, or the session expired. "
        "The user must log in manually again."
    ),
    responses=_ERRORS,
)
async def require_reauth(
    profile_id: ProfileId,
    body: ReauthRequest,
    request: Request,
    user: CurrentUserDep,
    session: UserDbSessionDep,
) -> BrowserProfile:
    profile = await _owned_or_404(request, session, user.id, profile_id, "browser_profile.reauth")
    _move(profile, BrowserProfileStatus.NEEDS_REAUTH)
    profile.reauth_reason = body.reason.value
    await _finish(request, session, user.id, profile, "browser_profile.reauth")
    return profile


@router.post(
    "/{profile_id}/confirm-login",
    response_model=BrowserProfileOut,
    summary="Local client reports that the user logged in manually",
    description=(
        "The server cannot verify a login that happened on the user's device; this records the "
        "local client's report only."
    ),
    responses=_ERRORS,
)
async def confirm_login(
    profile_id: ProfileId, request: Request, user: CurrentUserDep, session: UserDbSessionDep
) -> BrowserProfile:
    profile = await _owned_or_404(request, session, user.id, profile_id, "browser_profile.login")
    if profile.status != BrowserProfileStatus.NEEDS_REAUTH.value:
        raise AppError(
            "This action is not allowed for the profile's current state.",
            status_code=409,
            code="invalid_state",
        )
    _move(profile, BrowserProfileStatus.ACTIVE)
    profile.reauth_reason = None
    profile.disconnected_at = None
    profile.cleared_at = None
    profile.last_used_at = datetime.now(UTC)
    await _finish(request, session, user.id, profile, "browser_profile.login")
    return profile


async def _end_session(
    request: Request,
    session: AsyncSession,
    user_id: uuid.UUID,
    profile_id: uuid.UUID,
    *,
    target: BrowserProfileStatus,
    action: str,
    local_action: LocalAction,
) -> BrowserProfileActionResponse:
    profile = await _owned_or_404(request, session, user_id, profile_id, action)
    _move(profile, target)
    now = datetime.now(UTC)
    if target is BrowserProfileStatus.DISCONNECTED:
        profile.disconnected_at = now
    else:
        profile.cleared_at = now
    await _finish(request, session, user_id, profile, action)
    return BrowserProfileActionResponse(
        profile=BrowserProfileOut.model_validate(profile), local_action=local_action
    )


@router.post(
    "/{profile_id}/disconnect",
    response_model=BrowserProfileActionResponse,
    summary="Disconnect a browser profile (user-controlled)",
    description=(
        "Confirms the Supabase session is still active. The local client must close the session."
    ),
    responses=_ERRORS,
)
async def disconnect_profile(
    profile_id: ProfileId, request: Request, user: SensitiveUserDep, session: UserDbSessionDep
) -> BrowserProfileActionResponse:
    return await _end_session(
        request,
        session,
        user.id,
        profile_id,
        target=BrowserProfileStatus.DISCONNECTED,
        action="browser_profile.disconnect",
        local_action="close_session",
    )


@router.post(
    "/{profile_id}/clear-session",
    response_model=BrowserProfileActionResponse,
    summary="Clear a browser session",
    description=(
        "Marks the session cleared. The server holds no profile data, so the local client must "
        "wipe the local profile (cookies, storage, key) itself."
    ),
    responses=_ERRORS,
)
async def clear_session(
    profile_id: ProfileId, request: Request, user: SensitiveUserDep, session: UserDbSessionDep
) -> BrowserProfileActionResponse:
    return await _end_session(
        request,
        session,
        user.id,
        profile_id,
        target=BrowserProfileStatus.CLEARED,
        action="browser_profile.clear",
        local_action="wipe_local_session",
    )


@router.delete(
    "/{profile_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a browser profile record",
    description="Deletes the server-side metadata. The local client must wipe its own data.",
    responses=_ERRORS,
)
async def delete_profile(
    profile_id: ProfileId, request: Request, user: SensitiveUserDep, session: UserDbSessionDep
) -> Response:
    profile = await _owned_or_404(request, session, user.id, profile_id, "browser_profile.delete")
    audit.stage(
        session,
        user_id=user.id,
        action="browser_profile.delete",
        resource_type=RESOURCE,
        resource_id=profile.id,
        outcome="success",
        request_id=_request_id(request),
    )
    await session.delete(profile)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
