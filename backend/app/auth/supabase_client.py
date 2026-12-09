"""Minimal async client for the Supabase Auth (GoTrue) REST API.

Supabase owns passwords, sessions and email flows; this client just relays requests.
Passwords and tokens are only ever held in memory for the duration of a call: they are
never logged, and upstream error text is never forwarded to API clients.
"""

import logging
from dataclasses import dataclass
from typing import Any, Final, Literal

import httpx

logger = logging.getLogger("callisto.auth.supabase")

LogoutScope = Literal["local", "global", "others"]
_UNAVAILABLE_STATUSES: Final = frozenset({500, 502, 503, 504})


class SupabaseAuthError(Exception):
    """Failure reported by (or while reaching) Supabase Auth. Safe to log."""

    def __init__(self, *, status_code: int | None, error_code: str | None) -> None:
        super().__init__(f"status={status_code} code={error_code}")
        self.status_code = status_code
        self.error_code = error_code

    @property
    def is_unavailable(self) -> bool:
        return self.status_code is None or self.status_code in _UNAVAILABLE_STATUSES


@dataclass(frozen=True, slots=True, repr=False)
class SupabaseSession:
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int
    expires_at: int | None
    user_id: str | None
    email: str | None

    def __repr__(self) -> str:  # never print tokens
        return f"SupabaseSession(user_id={self.user_id!r})"


@dataclass(frozen=True, slots=True)
class SignUpOutcome:
    """Either a session (email confirmation disabled) or just 'check your email'."""

    session: SupabaseSession | None
    email_confirmation_required: bool


def _parse_session(data: Any) -> SupabaseSession:
    if not isinstance(data, dict):
        raise SupabaseAuthError(status_code=None, error_code="bad_upstream_response")
    try:
        user = data.get("user")
        user = user if isinstance(user, dict) else {}
        expires_at = data.get("expires_at")
        return SupabaseSession(
            access_token=str(data["access_token"]),
            refresh_token=str(data["refresh_token"]),
            token_type="bearer",
            expires_in=int(data["expires_in"]),
            expires_at=int(expires_at) if expires_at is not None else None,
            user_id=str(user["id"]) if user.get("id") else None,
            email=str(user["email"]) if user.get("email") else None,
        )
    except (KeyError, TypeError, ValueError):
        raise SupabaseAuthError(status_code=None, error_code="bad_upstream_response") from None


class SupabaseAuthClient:
    """Thin wrapper over ``httpx.AsyncClient`` bound to one Supabase project."""

    def __init__(
        self,
        base_url: str,
        anon_key: str,
        *,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._http = httpx.AsyncClient(
            base_url=base_url,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            headers={"apikey": anon_key, "Content-Type": "application/json"},
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def sign_up(self, email: str, password: str) -> SignUpOutcome:
        data = await self._request("POST", "/signup", json={"email": email, "password": password})
        if isinstance(data, dict) and "access_token" in data:
            return SignUpOutcome(session=_parse_session(data), email_confirmation_required=False)
        # Without an access token Supabase is waiting for the user to confirm their email.
        return SignUpOutcome(session=None, email_confirmation_required=True)

    async def sign_in_with_password(self, email: str, password: str) -> SupabaseSession:
        data = await self._request(
            "POST",
            "/token",
            params={"grant_type": "password"},
            json={"email": email, "password": password},
        )
        return _parse_session(data)

    async def refresh_session(self, refresh_token: str) -> SupabaseSession:
        data = await self._request(
            "POST",
            "/token",
            params={"grant_type": "refresh_token"},
            json={"refresh_token": refresh_token},
        )
        return _parse_session(data)

    async def sign_out(self, access_token: str, scope: LogoutScope = "local") -> None:
        await self._request(
            "POST", "/logout", params={"scope": scope}, access_token=access_token, expect_body=False
        )

    async def get_session_user(self, access_token: str) -> dict[str, Any] | None:
        """Supabase's own record of this token's user, or ``None`` if the session is gone."""
        try:
            data = await self._request("GET", "/user", access_token=access_token)
        except SupabaseAuthError as exc:
            if exc.is_unavailable:
                raise
            return None
        return data if isinstance(data, dict) else {}

    async def is_session_active(self, access_token: str) -> bool:
        """Ask Supabase whether this token's session/user still exists."""
        return await self.get_session_user(access_token) is not None

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        access_token: str | None = None,
        expect_body: bool = True,
    ) -> Any:
        headers = {"Authorization": f"Bearer {access_token}"} if access_token else None
        try:
            response = await self._http.request(
                method, path, json=json, params=params, headers=headers
            )
        except httpx.HTTPError as exc:
            # Only the exception class is logged: its text may contain request details.
            logger.error("Supabase Auth unreachable (%s)", type(exc).__name__)
            raise SupabaseAuthError(status_code=None, error_code="unreachable") from None

        if response.status_code >= 400:
            error_code = _extract_error_code(response)
            logger.info(
                "Supabase Auth %s %s -> %s (%s)", method, path, response.status_code, error_code
            )
            raise SupabaseAuthError(status_code=response.status_code, error_code=error_code)

        if not expect_body or not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            raise SupabaseAuthError(status_code=None, error_code="bad_upstream_response") from None


def _extract_error_code(response: httpx.Response) -> str | None:
    try:
        body = response.json()
    except ValueError:
        return None
    if isinstance(body, dict):
        code = body.get("error_code") or body.get("code")
        if isinstance(code, str) and len(code) <= 100:
            return code
    return None
