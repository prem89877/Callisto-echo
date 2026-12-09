"""Supabase JWT verification.

Two signing setups are supported, selected explicitly by configuration (never inferred
from the token, which prevents algorithm-confusion attacks):

* ``jwks``          - asymmetric signing keys (ES256 / RS256); public keys are fetched from
                      ``<SUPABASE_URL>/auth/v1/.well-known/jwks.json``.
* ``legacy_secret`` - the legacy shared JWT secret (HS256).

The verifier checks signature, expiry, issuer, audience, the allowed algorithm and the
required identity claims. Nothing in the token is trusted before the signature is valid.
Tokens are never logged.
"""

import inspect
import logging
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MethodType
from typing import Any, Final, Protocol
from uuid import UUID

import jwt
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError, PyJWTError

from app.auth.exceptions import (
    AuthServiceUnavailableError,
    InvalidTokenError,
    TokenExpiredError,
)
from app.auth.models import AuthenticatedUser

logger = logging.getLogger("callisto.auth")

ASYMMETRIC_ALGORITHMS: Final = ("ES256", "RS256")
SYMMETRIC_ALGORITHMS: Final = ("HS256",)
REQUIRED_CLAIMS: Final = ("exp", "sub", "aud", "iss")
EXPECTED_ROLE: Final = "authenticated"
MAX_TOKEN_LENGTH: Final = 8192


class SigningKeyProvider(Protocol):
    """Resolves the key used to verify a token's signature."""

    def get_key(self, token: str) -> Any:
        """Return the verification key or raise ``InvalidTokenError`` /
        ``AuthServiceUnavailableError``."""
        ...


class JwksKeyProvider:
    """Public keys from a JWKS endpoint, cached by PyJWT's maintained ``PyJWKClient``.

    ``cooldown_duration`` stops an attacker from forcing a JWKS refetch on every request
    by sending tokens with random ``kid`` values.
    """

    def __init__(
        self,
        jwks_url: str,
        *,
        cache_seconds: float = 600.0,
        timeout: float = 10.0,
        cooldown_seconds: float = 30.0,
    ) -> None:
        client_options: dict[str, Any] = {
            "cache_jwk_set": True,
            "lifespan": cache_seconds,
            "timeout": timeout,
        }
        # PyJWT added native unknown-kid refresh throttling after earlier 2.x releases.
        # Keep compatibility with the declared lower bound while retaining the same
        # protection when running against an older, otherwise compatible PyJWT.
        if "cooldown_duration" in inspect.signature(PyJWKClient.__init__).parameters:
            client_options["cooldown_duration"] = cooldown_seconds
        self._client = PyJWKClient(jwks_url, **client_options)
        if "cooldown_duration" not in inspect.signature(PyJWKClient.__init__).parameters:
            self._install_legacy_refresh_cooldown(cooldown_seconds)

    def _install_legacy_refresh_cooldown(self, cooldown_seconds: float) -> None:
        """Throttle forced JWKS refreshes on PyJWT releases without native support."""
        lock = threading.Lock()
        last_refresh = [float("-inf")]

        def get_signing_key(client: PyJWKClient, kid: str) -> Any:
            cache = client.jwk_set_cache
            cache_was_populated = cache is not None and cache.get() is not None
            signing_keys = client.get_signing_keys()
            signing_key = client.match_kid(signing_keys, kid)
            if signing_key is not None:
                return signing_key
            with lock:
                now = time.monotonic()
                if not cache_was_populated:
                    # The initial fetch already contacted the endpoint; do not immediately
                    # issue a second request just because this first token has an unknown kid.
                    last_refresh[0] = now
                elif now - last_refresh[0] >= cooldown_seconds:
                    last_refresh[0] = now
                    signing_keys = client.get_signing_keys(refresh=True)
                    signing_key = client.match_kid(signing_keys, kid)
                    if signing_key is not None:
                        return signing_key
            raise PyJWKClientError(f'Unable to find a signing key that matches: "{kid}"')

        self._client.get_signing_key = MethodType(  # type: ignore[method-assign]
            get_signing_key, self._client
        )

    def get_key(self, token: str) -> Any:
        try:
            return self._client.get_signing_key_from_jwt(token).key
        except PyJWKClientConnectionError as exc:
            logger.error("JWKS endpoint unreachable (%s)", type(exc).__name__)
            raise AuthServiceUnavailableError("jwks_unreachable") from None
        except PyJWKClientError:
            # Unknown 'kid', empty key set, or a key set the endpoint should not serve.
            raise InvalidTokenError("unknown_signing_key") from None
        except PyJWTError:
            raise InvalidTokenError("invalid_signing_key") from None


class SharedSecretKeyProvider:
    """Legacy HS256 shared secret."""

    def __init__(self, secret: str) -> None:
        if not secret:
            raise ValueError("A non-empty JWT secret is required.")
        self._secret = secret

    def get_key(self, token: str) -> Any:
        return self._secret


@dataclass(frozen=True, slots=True)
class JwtVerifierConfig:
    issuer: str
    audience: str
    algorithms: tuple[str, ...]
    leeway_seconds: int = 10


class SupabaseJwtVerifier:
    """Turns a bearer token into an ``AuthenticatedUser`` or raises."""

    def __init__(self, config: JwtVerifierConfig, key_provider: SigningKeyProvider) -> None:
        if not config.algorithms:
            raise ValueError("At least one signing algorithm is required.")
        if "none" in {a.lower() for a in config.algorithms}:
            raise ValueError("The 'none' algorithm is never allowed.")
        self._config = config
        self._keys = key_provider

    def verify(self, token: str) -> AuthenticatedUser:
        if not token or len(token) > MAX_TOKEN_LENGTH or token.count(".") != 2:
            raise InvalidTokenError("malformed")

        # 1. Reject disallowed algorithms *before* touching any key. The unverified
        #    header is used for nothing else than this check and the key lookup.
        try:
            header = jwt.get_unverified_header(token)
        except PyJWTError:
            raise InvalidTokenError("malformed") from None
        if header.get("alg") not in self._config.algorithms:
            raise InvalidTokenError("algorithm_not_allowed")

        # 2. Resolve the key, then verify signature + claims in one call.
        key = self._keys.get_key(token)
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=list(self._config.algorithms),
                audience=self._config.audience,
                issuer=self._config.issuer,
                leeway=self._config.leeway_seconds,
                options={
                    "require": list(REQUIRED_CLAIMS),
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except jwt.ExpiredSignatureError:
            # PyJWT checks the signature first, so forged tokens never reach this branch.
            raise TokenExpiredError() from None
        except PyJWTError as exc:
            raise InvalidTokenError(_reason_slug(exc)) from None
        except (TypeError, ValueError):
            # PyJWT raises these (not PyJWTError) when the key type does not match the
            # token's algorithm, e.g. an RSA token presented against an EC key.
            raise InvalidTokenError("invalid_signing_key") from None

        return self._build_user(claims)

    @staticmethod
    def _build_user(claims: Mapping[str, Any]) -> AuthenticatedUser:
        try:
            user_id = UUID(str(claims["sub"]))
        except (ValueError, TypeError):
            raise InvalidTokenError("invalid_subject") from None

        role = claims.get("role")
        if role != EXPECTED_ROLE:
            # Rejects the anon / service_role API-key JWTs even if they somehow verify.
            raise InvalidTokenError("unexpected_role")

        session_id = _optional_uuid(claims.get("session_id"))
        email = claims.get("email")
        app_metadata = claims.get("app_metadata")
        provider = app_metadata.get("provider") if isinstance(app_metadata, dict) else None
        aal = claims.get("aal")

        try:
            expires_at = datetime.fromtimestamp(float(claims["exp"]), tz=UTC)
        except (TypeError, ValueError, OverflowError, OSError):
            raise InvalidTokenError("invalid_expiry") from None

        return AuthenticatedUser(
            id=user_id,
            email=email if isinstance(email, str) and 0 < len(email) <= 320 else None,
            email_verified=bool(claims.get("email_verified") is True
                                or claims.get("email_confirmed_at")),
            role=role,
            is_anonymous=claims.get("is_anonymous") is True,
            session_id=session_id,
            authentication_level=aal if isinstance(aal, str) else None,
            auth_provider=provider if isinstance(provider, str) else None,
            token_expires_at=expires_at,
        )


def _optional_uuid(value: object) -> UUID | None:
    if value is None:
        return None
    try:
        return UUID(str(value))
    except ValueError:
        return None


def _reason_slug(exc: PyJWTError) -> str:
    """Stable, token-free reason for logs (PyJWT messages are not echoed)."""
    mapping = {
        "InvalidSignatureError": "invalid_signature",
        "InvalidAudienceError": "invalid_audience",
        "InvalidIssuerError": "invalid_issuer",
        "MissingRequiredClaimError": "missing_claim",
        "ImmatureSignatureError": "not_yet_valid",
        "InvalidIssuedAtError": "invalid_iat",
        "InvalidAlgorithmError": "algorithm_not_allowed",
        "DecodeError": "malformed",
        "InvalidKeyError": "invalid_signing_key",
    }
    return mapping.get(type(exc).__name__, "invalid")
