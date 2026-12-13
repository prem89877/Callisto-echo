"""Authentication endpoints. Supabase Auth is the identity provider."""

from datetime import UTC, datetime
from typing import Annotated, Any, Final

from fastapi import APIRouter, Query, Response, status
from sqlalchemy import text, update

from app.aasf.verification import revoke_session_verification, revoke_user_verifications
from app.api.deps import AccessTokenDep, CurrentUserDep, OptionalUserDbSessionDep, SupabaseAuthDep
from app.auth import http_errors
from app.auth.models import AuthenticatedUser
from app.auth.supabase_client import (
    LogoutScope,
    SignUpOutcome,
    SupabaseAuthClient,
    SupabaseAuthError,
    SupabaseSession,
)
from app.core.exceptions import AppError
from app.db.models.security import SensitiveVerification
from app.schemas.auth import (
    LoginRequest,
    RefreshRequest,
    SessionResponse,
    SessionUser,
    SignUpRequest,
    SignUpResponse,
)
from app.schemas.common import ErrorResponse

router = APIRouter(prefix="/auth", tags=["auth"])

_NO_STORE: Final = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_AUTH_ERRORS: Final[dict[int | str, dict[str, Any]]] = {
    401: {"model": ErrorResponse, "description": "Missing, invalid or expired access token."},
    503: {"model": ErrorResponse, "description": "Authentication is unavailable."},
}


def _require_client(client: SupabaseAuthClient | None) -> SupabaseAuthClient:
    if client is None:
        raise http_errors.auth_not_configured()
    return client


def _to_session_response(session: SupabaseSession) -> SessionResponse:
    user = SessionUser(id=session.user_id, email=session.email) if session.user_id else None
    return SessionResponse(
        access_token=session.access_token,
        refresh_token=session.refresh_token,
        expires_in=session.expires_in,
        expires_at=session.expires_at,
        user=user,
    )


def _signup_error(exc: SupabaseAuthError) -> AppError:
    if exc.is_unavailable:
        return http_errors.auth_unavailable()
    code = exc.error_code
    if exc.status_code == 429 or (code or "").startswith("over_"):
        return AppError(
            "Too many attempts. Please try again later.", status_code=429, code="rate_limited"
        )
    if code == "weak_password":
        return AppError(
            "The password does not meet the strength requirements.",
            status_code=422,
            code="weak_password",
        )
    if code == "signup_disabled":
        return AppError("Sign-ups are currently disabled.", status_code=403, code="signup_disabled")
    # Includes "user already exists": a generic answer avoids confirming which emails
    # have accounts.
    return AppError(
        "Unable to create the account with the provided details.",
        status_code=400,
        code="signup_failed",
    )


def _login_error(exc: SupabaseAuthError) -> AppError:
    if exc.is_unavailable:
        return http_errors.auth_unavailable()
    if exc.status_code == 429 or (exc.error_code or "").startswith("over_"):
        return AppError(
            "Too many attempts. Please try again later.", status_code=429, code="rate_limited"
        )
    if exc.error_code == "email_not_confirmed":
        return AppError(
            "Email address is not confirmed.", status_code=403, code="email_not_confirmed"
        )
    return AppError(
        "Invalid email or password.",
        status_code=401,
        code="invalid_credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.post(
    "/signup",
    response_model=SignUpResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create an account",
    description=(
        "Registers a user with Supabase Auth. The password is forwarded to Supabase and "
        "never stored or logged here. Depending on the project's settings the response "
        "contains a session or asks the user to confirm their email."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Sign-up failed."},
        422: {"model": ErrorResponse, "description": "Invalid or weak input."},
        503: _AUTH_ERRORS[503],
    },
)
async def signup(
    payload: SignUpRequest, response: Response, auth_client: SupabaseAuthDep
) -> SignUpResponse:
    client = _require_client(auth_client)
    response.headers.update(_NO_STORE)
    try:
        outcome: SignUpOutcome = await client.sign_up(
            payload.email, payload.password.get_secret_value()
        )
    except SupabaseAuthError as exc:
        raise _signup_error(exc) from None
    session = _to_session_response(outcome.session) if outcome.session else None
    return SignUpResponse(
        session=session, email_confirmation_required=outcome.email_confirmation_required
    )


@router.post(
    "/login",
    response_model=SessionResponse,
    summary="Log in with email and password",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid email or password."},
        403: {"model": ErrorResponse, "description": "Email not confirmed."},
        503: _AUTH_ERRORS[503],
    },
)
async def login(
    payload: LoginRequest, response: Response, auth_client: SupabaseAuthDep
) -> SessionResponse:
    client = _require_client(auth_client)
    response.headers.update(_NO_STORE)
    try:
        session = await client.sign_in_with_password(
            payload.email, payload.password.get_secret_value()
        )
    except SupabaseAuthError as exc:
        raise _login_error(exc) from None
    return _to_session_response(session)


@router.post(
    "/refresh",
    response_model=SessionResponse,
    summary="Exchange a refresh token for a new session",
    description="Call this when the access token expires (HTTP 401 with code `token_expired`).",
    responses=_AUTH_ERRORS,
)
async def refresh(
    payload: RefreshRequest, response: Response, auth_client: SupabaseAuthDep
) -> SessionResponse:
    client = _require_client(auth_client)
    response.headers.update(_NO_STORE)
    try:
        session = await client.refresh_session(payload.refresh_token.get_secret_value())
    except SupabaseAuthError as exc:
        if exc.is_unavailable:
            raise http_errors.auth_unavailable() from None
        raise http_errors.invalid_token() from None
    return _to_session_response(session)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Log out",
    description=(
        "Revokes the current Supabase session. Requires a valid access token. "
        "`scope=local` ends this session, `global` all sessions, `others` all except this one. "
        "An already-revoked session still returns 204."
    ),
    responses=_AUTH_ERRORS,
)
async def logout(
    _user: CurrentUserDep,
    token: AccessTokenDep,
    auth_client: SupabaseAuthDep,
    session: OptionalUserDbSessionDep,
    scope: Annotated[LogoutScope, Query()] = "local",
) -> Response:
    client = _require_client(auth_client)
    try:
        await client.sign_out(token, scope)
    except SupabaseAuthError as exc:
        if exc.is_unavailable:
            raise http_errors.auth_unavailable() from None
        # 401/403/404 from Supabase: the session is already gone, which is the goal.
    if session is not None:
        if scope == "global":
            await revoke_user_verifications(session, user_id=_user.id)
        elif _user.session_id is not None and scope == "local":
            await revoke_session_verification(
                session, user_id=_user.id, session_id=_user.session_id
            )
        elif scope == "others" and _user.session_id is not None:
            # Keep the current session's window; revoke every other session's window.
            await session.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
            await session.execute(
                update(SensitiveVerification)
                .where(
                    SensitiveVerification.user_id == _user.id,
                    SensitiveVerification.session_id != _user.session_id,
                    SensitiveVerification.status == "ACTIVE",
                )
                .values(status="REVOKED", expires_at=datetime.now(UTC))
            )
        elif scope == "others":
            # Current session unknown: fail closed and revoke all windows.
            await revoke_user_verifications(session, user_id=_user.id)
        await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT, headers=_NO_STORE)


@router.get(
    "/me",
    response_model=AuthenticatedUser,
    summary="Current user",
    description=(
        "Returns the identity proven by the access token. The token's signature, expiry, "
        "issuer, audience and algorithm are verified on every request."
    ),
    responses=_AUTH_ERRORS,
)
async def me(user: CurrentUserDep, response: Response) -> AuthenticatedUser:
    response.headers.update(_NO_STORE)
    return user
