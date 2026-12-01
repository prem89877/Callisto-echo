"""Builds the token verifier from settings."""

from app.auth.verifier import (
    ASYMMETRIC_ALGORITHMS,
    SYMMETRIC_ALGORITHMS,
    JwksKeyProvider,
    JwtVerifierConfig,
    SharedSecretKeyProvider,
    SupabaseJwtVerifier,
)
from app.core.config import Settings


def build_token_verifier(settings: Settings) -> SupabaseJwtVerifier | None:
    """Return a verifier, or ``None`` when auth is not configured.

    No network access happens here: JWKS keys are fetched lazily on first use.
    """
    issuer = settings.jwt_issuer
    if not settings.auth_configured or issuer is None:
        return None

    algorithms: tuple[str, ...]
    provider: SharedSecretKeyProvider | JwksKeyProvider
    if settings.supabase_jwt_mode == "legacy_secret":
        secret = settings.supabase_jwt_secret
        if secret is None:
            return None
        algorithms = SYMMETRIC_ALGORITHMS
        provider = SharedSecretKeyProvider(secret.get_secret_value())
    else:
        jwks_url = settings.jwks_url
        if jwks_url is None:
            return None
        algorithms = ASYMMETRIC_ALGORITHMS
        provider = JwksKeyProvider(
            jwks_url,
            cache_seconds=settings.supabase_jwks_cache_seconds,
            timeout=settings.supabase_http_timeout,
        )

    return SupabaseJwtVerifier(
        JwtVerifierConfig(
            issuer=issuer,
            audience=settings.supabase_jwt_audience,
            algorithms=algorithms,
            leeway_seconds=settings.auth_jwt_leeway_seconds,
        ),
        provider,
    )
