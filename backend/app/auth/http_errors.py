"""HTTP error factories for authentication failures (consistent envelope + headers)."""

from typing import Final

from app.core.exceptions import AppError

_BEARER: Final = "Bearer"
_BEARER_INVALID: Final = 'Bearer error="invalid_token"'


def not_authenticated() -> AppError:
    return AppError(
        "Authentication required.",
        status_code=401,
        code="not_authenticated",
        headers={"WWW-Authenticate": _BEARER},
    )


def invalid_token() -> AppError:
    # One message for every kind of invalid token: do not reveal *why* it was rejected.
    return AppError(
        "Invalid authentication token.",
        status_code=401,
        code="invalid_token",
        headers={"WWW-Authenticate": _BEARER_INVALID},
    )


def token_expired() -> AppError:
    return AppError(
        "Authentication token has expired.",
        status_code=401,
        code="token_expired",
        headers={"WWW-Authenticate": _BEARER_INVALID},
    )


def auth_not_configured() -> AppError:
    return AppError(
        "Authentication is not configured on this server.",
        status_code=503,
        code="auth_not_configured",
    )


def auth_unavailable() -> AppError:
    return AppError(
        "The authentication service is temporarily unavailable. Please try again later.",
        status_code=503,
        code="auth_unavailable",
        headers={"Retry-After": "5"},
    )
