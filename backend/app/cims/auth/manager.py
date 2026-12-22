"""Central Authentication Manager. AASF decides first; holding a credential grants nothing.

User-owned credentials are looked up with the authorized subject id only, so no caller can
name another user's row.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass

from app.cims.auth.oauth import TokenRefresher
from app.cims.auth.store import (
    BrowserSessionStore,
    Clock,
    CredentialAudit,
    OAuthGrantStore,
    PlatformCredentialStore,
)
from app.cims.auth.types import CredentialCategory, CredentialError, Environment, Secret
from app.cims.foundation.ports import AuthorizationPort
from app.shared_types.failures import FailureClass


@dataclass(frozen=True, slots=True)
class AccessContext:
    provider_id: str
    operation_id: str
    subject_id: str | None
    correlation_id: str
    environment: Environment


class CentralAuthManager:
    def __init__(
        self,
        *,
        platform: PlatformCredentialStore,
        grants: OAuthGrantStore,
        browser: BrowserSessionStore,
        audit: CredentialAudit,
        authorization: AuthorizationPort | None = None,
        refreshers: Mapping[str, TokenRefresher] | None = None,
        clock: Clock = time.time,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        expiry_skew: float = 60.0,
        lease_seconds: float = 60.0,
        wait_attempts: int = 100,
    ) -> None:
        self._platform, self._grants, self._browser = platform, grants, browser
        self._audit = audit
        self._authorization = authorization
        self._refreshers = dict(refreshers or {})
        self._clock, self._sleep = clock, sleep
        self._skew, self._lease_seconds, self._wait_attempts = (
            expiry_skew,
            lease_seconds,
            wait_attempts,
        )

    async def platform_secret(self, context: AccessContext, auth_type: str = "api_key") -> Secret:
        async def load() -> Secret:
            return await self._platform.get(context.provider_id, context.environment, auth_type)

        return await self._guarded(CredentialCategory.PLATFORM, context, load)

    async def oauth_access_token(
        self, context: AccessContext, required_scopes: tuple[str, ...] = ()
    ) -> Secret:
        async def load() -> Secret:
            return await self._oauth(context, required_scopes)

        return await self._guarded(CredentialCategory.OAUTH, context, load)

    async def browser_session_ref(self, context: AccessContext) -> Secret:
        async def load() -> Secret:
            row = await self._browser.load(
                **self._browser.key(self._user(context), context.provider_id, context.environment)
            )
            self._browser.check(row)
            return self._browser.open(row, "ref_ciphertext")

        return await self._guarded(CredentialCategory.BROWSER, context, load)

    async def _guarded(
        self,
        category: CredentialCategory,
        context: AccessContext,
        load: Callable[[], Awaitable[Secret]],
    ) -> Secret:
        outcome, reason = "success", None
        try:
            await self._authorize(context)
            return await load()
        except CredentialError as exc:
            outcome, reason = "denied", exc.reason[:64]
            raise
        except Exception:
            outcome, reason = "error", "internal_error"
            raise
        finally:
            await self._audit.record(
                category,
                "access",
                context.provider_id,
                subject_id=context.subject_id,
                correlation_id=context.correlation_id,
                outcome=outcome,
                reason=reason,
            )

    async def _authorize(self, context: AccessContext) -> None:
        if self._authorization is None:
            raise CredentialError("authorization_not_wired")
        allowed = await self._authorization.authorize(
            provider_id=context.provider_id,
            operation_id=context.operation_id,
            subject_id=context.subject_id,
            correlation_id=context.correlation_id,
        )
        if allowed is not True:
            raise CredentialError("authorization_denied")

    @staticmethod
    def _user(context: AccessContext) -> uuid.UUID:
        try:
            return uuid.UUID(str(context.subject_id))
        except ValueError:
            raise CredentialError("subject_required") from None

    async def _oauth(self, context: AccessContext, required: tuple[str, ...]) -> Secret:
        key = self._grants.key(self._user(context), context.provider_id, context.environment)
        for _ in range(self._wait_attempts):
            row = await self._grants.load(**key)
            self._grants.check(row, allow_expired=True)
            if not set(required) <= set(row.scopes):
                raise CredentialError("insufficient_scope")
            if row.expires_at is None or row.expires_at > self._clock() + self._skew:
                return self._grants.open(row, "access_ciphertext")
            refresher = self._refreshers.get(context.provider_id)
            if refresher is None or not row.refresh_ciphertext:
                if row.expires_at > self._clock():
                    return self._grants.open(row, "access_ciphertext")
                raise CredentialError("credential_expired")
            lease = str(uuid.uuid4())
            if await self._grants.claim_refresh(row, lease, self._lease_seconds):
                await self._refresh(context, key, lease, refresher)
            else:
                await self._sleep(0.1)
        raise CredentialError("refresh_in_progress", FailureClass.DEPENDENCY_UNAVAILABLE)

    async def _refresh(
        self,
        context: AccessContext,
        key: dict[str, object],
        lease: str,
        refresher: TokenRefresher,
    ) -> None:
        # Re-read after the claim so a rotated refresh token is never replayed.
        row = await self._grants.load(**key)
        self._grants.check(row, allow_expired=True)
        try:
            client = await self._platform.get(
                context.provider_id, context.environment, "oauth2_client"
            )
            response = await refresher.refresh(self._grants.open(row, "refresh_ciphertext"), client)
        except Exception as exc:
            reauth = isinstance(exc, CredentialError) and exc.reason == "reauth_required"
            retry_after = getattr(exc, "retry_after_seconds", None)
            await self._grants.fail_refresh(
                key,
                lease,
                reauth=reauth,
                cooldown=max(retry_after or 0.0, 5.0),
                correlation_id=context.correlation_id,
            )
            if isinstance(exc, CredentialError):
                raise
            raise CredentialError("refresh_failed", FailureClass.DEPENDENCY_UNAVAILABLE) from None
        await self._grants.finish_refresh(
            key,
            lease,
            access_token=response.access_token,
            refresh_token=response.refresh_token,
            expires_at=None if response.expires_in is None else self._clock() + response.expires_in,
            scopes=response.scopes,
            correlation_id=context.correlation_id,
        )
