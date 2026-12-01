"""Authentication request/response schemas."""

import re
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
)

_EMAIL_PATTERN = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")


def _validate_email(value: str) -> str:
    if not _EMAIL_PATTERN.fullmatch(value):
        raise ValueError("Enter a valid email address.")
    return value.lower()


Email = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=3, max_length=254),
    AfterValidator(_validate_email),
]


def _validate_password_length(value: SecretStr) -> SecretStr:
    # bcrypt (used by Supabase) only considers the first 72 bytes.
    if len(value.get_secret_value().encode()) > 72:
        raise ValueError("Password must be at most 72 bytes long.")
    return value


Password = Annotated[
    SecretStr, Field(min_length=8, max_length=72), AfterValidator(_validate_password_length)
]


class _StrictRequest(BaseModel):
    """Request bodies reject unknown fields (e.g. a client-supplied user id)."""

    model_config = ConfigDict(extra="forbid")


class SignUpRequest(_StrictRequest):
    email: Email
    password: Password


class LoginRequest(_StrictRequest):
    email: Email
    # No strength rules on login: only presence, so old passwords keep working.
    password: SecretStr = Field(min_length=1, max_length=1024)


class RefreshRequest(_StrictRequest):
    refresh_token: SecretStr = Field(min_length=1, max_length=2048)


class SessionUser(BaseModel):
    id: str
    email: str | None = None


class SessionResponse(BaseModel):
    """A Supabase session. Treat the tokens as secrets: never log or persist them."""

    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(description="Seconds until the access token expires.")
    expires_at: int | None = Field(default=None, description="Unix time the access token expires.")
    user: SessionUser | None = None


class SignUpResponse(BaseModel):
    session: SessionResponse | None = Field(
        default=None, description="Present only when email confirmation is disabled."
    )
    email_confirmation_required: bool
