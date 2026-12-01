"""Framework-independent authentication exceptions."""


class AuthenticationError(Exception):
    """Base class. Messages are for logs only and never contain token material."""


class InvalidTokenError(AuthenticationError):
    """The token is malformed, forged, or fails issuer/audience/claim validation."""

    def __init__(self, reason: str = "invalid") -> None:
        super().__init__(reason)
        self.reason = reason


class TokenExpiredError(InvalidTokenError):
    """The token signature is valid but it has expired."""

    def __init__(self) -> None:
        super().__init__("expired")


class AuthServiceUnavailableError(AuthenticationError):
    """Verification could not be completed (e.g. JWKS endpoint unreachable).

    This is an infrastructure failure, not a statement about the token.
    """
