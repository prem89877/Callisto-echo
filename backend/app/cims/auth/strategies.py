"""Provider auth strategies. New auth styles implement ``AuthStrategy``.

Header names and prefixes are per-provider configuration taken from provider documentation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from app.cims.auth.manager import AccessContext, CentralAuthManager
from app.cims.auth.types import Secret


@dataclass(frozen=True, slots=True)
class AuthMaterial:
    """For the adapter only. ``repr`` stays redacted; never put it in a payload or prompt."""

    headers: dict[str, Secret] = field(default_factory=dict)
    session_ref: Secret | None = None


class AuthStrategy(Protocol):
    async def authenticate(
        self, manager: CentralAuthManager, context: AccessContext
    ) -> AuthMaterial: ...


@dataclass(frozen=True, slots=True)
class ApiKeyStrategy:
    header_name: str
    prefix: str = ""

    async def authenticate(
        self, manager: CentralAuthManager, context: AccessContext
    ) -> AuthMaterial:
        key = await manager.platform_secret(context)
        return AuthMaterial(headers={self.header_name: Secret(self.prefix + key.reveal())})


@dataclass(frozen=True, slots=True)
class OAuth2BearerStrategy:
    required_scopes: tuple[str, ...] = ()

    async def authenticate(
        self, manager: CentralAuthManager, context: AccessContext
    ) -> AuthMaterial:
        token = await manager.oauth_access_token(context, self.required_scopes)
        return AuthMaterial(headers={"Authorization": Secret(f"Bearer {token.reveal()}")})


@dataclass(frozen=True, slots=True)
class BrowserSessionStrategy:
    async def authenticate(
        self, manager: CentralAuthManager, context: AccessContext
    ) -> AuthMaterial:
        return AuthMaterial(session_ref=await manager.browser_session_ref(context))
