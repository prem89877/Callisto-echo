"""RFC 6749 section 6 refresh. Endpoint and client-auth style come from verified provider docs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Literal, Protocol

import httpx

from app.cims.auth.types import CredentialError, Secret
from app.cims.foundation.throttle import parse_retry_after
from app.cims.security.egress import (
    Resolver,
    UnsafeUrl,
    check_public_url,
    check_resolved_url,
)
from app.shared_types.failures import FailureClass


@dataclass(frozen=True, slots=True)
class TokenResponse:
    access_token: Secret
    refresh_token: Secret | None = None
    expires_in: float | None = None
    scopes: tuple[str, ...] | None = None


class TokenRefresher(Protocol):
    async def refresh(self, refresh_token: Secret, client: Secret) -> TokenResponse:
        """``client`` is the platform ``oauth2_client`` secret (JSON id/secret)."""
        ...


class Rfc6749Refresher:
    def __init__(
        self,
        token_url: str,
        client_auth: Literal["client_secret_basic", "client_secret_post"],
        *,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        check_public_url(token_url)
        if client_auth not in ("client_secret_basic", "client_secret_post"):
            raise ValueError("unsupported client_auth")
        self._url = token_url
        self._client_auth = client_auth
        self._timeout = timeout
        self._transport = transport
        self._resolver = resolver

    async def _check_dns(self) -> None:
        """Refuse a host that resolves to a non-public address.

        httpx resolves again at connect time, so this narrows DNS rebinding but does not
        close it. An injected transport without a resolver opens no socket.
        """
        if self._transport is not None and self._resolver is None:
            return
        try:
            if self._resolver is None:
                await check_resolved_url(self._url)
            else:
                await check_resolved_url(self._url, resolver=self._resolver)
        except UnsafeUrl as exc:
            if str(exc) == "resolution_failed":
                raise CredentialError(
                    "token_endpoint_unreachable", FailureClass.DEPENDENCY_UNAVAILABLE
                ) from None
            raise CredentialError("token_endpoint_unsafe", FailureClass.POLICY) from None

    async def refresh(self, refresh_token: Secret, client: Secret) -> TokenResponse:
        await self._check_dns()
        ids = json.loads(client.reveal())
        form = {"grant_type": "refresh_token", "refresh_token": refresh_token.reveal()}
        auth: httpx.BasicAuth | None = None
        if self._client_auth == "client_secret_basic":
            auth = httpx.BasicAuth(ids["client_id"], ids["client_secret"])
        else:
            form |= {"client_id": ids["client_id"], "client_secret": ids["client_secret"]}
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout, transport=self._transport, follow_redirects=False
            ) as http:
                response = await http.post(
                    self._url, data=form, auth=auth or httpx.USE_CLIENT_DEFAULT
                )
        except httpx.HTTPError:
            raise CredentialError(
                "token_endpoint_unreachable", FailureClass.DEPENDENCY_UNAVAILABLE
            ) from None
        return self._parse(response)

    @staticmethod
    def _parse(response: httpx.Response) -> TokenResponse:
        try:
            body = response.json()
        except ValueError:
            body = None
        status = response.status_code
        if status == 429:
            raise CredentialError(
                "token_endpoint_rate_limited",
                FailureClass.RATE_LIMIT,
                parse_retry_after(response.headers.get("retry-after")),
            )
        if status >= 500:
            raise CredentialError("token_endpoint_error", FailureClass.DEPENDENCY_UNAVAILABLE)
        if status != 200:
            if isinstance(body, dict) and body.get("error") == "invalid_grant":
                raise CredentialError("reauth_required")
            raise CredentialError("token_request_rejected", FailureClass.PERMANENT)
        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise CredentialError("token_response_invalid", FailureClass.INVALID_RESPONSE)
        new_refresh = body.get("refresh_token")
        expires = body.get("expires_in")
        scope = body.get("scope")
        return TokenResponse(
            Secret(token),
            Secret(new_refresh) if isinstance(new_refresh, str) and new_refresh else None,
            float(expires) if isinstance(expires, int | float) and expires > 0 else None,
            tuple(scope.split()) if isinstance(scope, str) else None,
        )
