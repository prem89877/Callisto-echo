"""Verified user identity model."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AuthenticatedUser(BaseModel):
    """Identity derived exclusively from a *verified* Supabase access token.

    ``id`` (the token's ``sub`` claim) is the authoritative user identifier for the
    whole platform. Instances are only created by ``SupabaseJwtVerifier`` after the
    signature, expiry, issuer, audience and required claims were checked.

    Deliberately excluded: ``user_metadata`` (editable by the user, so untrusted) and
    anything supplied by the frontend.
    """

    model_config = ConfigDict(frozen=True)

    id: UUID = Field(description="Supabase user ID (verified 'sub' claim).")
    email: str | None = Field(default=None, description="Email from the verified token, if any.")
    email_verified: bool = Field(default=False,
                                 description="Email confirmation claim from the verified token.")
    role: str = Field(description="Supabase role claim; always 'authenticated' here.")
    is_anonymous: bool = Field(default=False, description="True for Supabase anonymous sign-ins.")
    session_id: UUID | None = Field(default=None, description="Supabase session ID, if present.")
    authentication_level: str | None = Field(
        default=None, description="Authenticator assurance level ('aal1' / 'aal2')."
    )
    auth_provider: str | None = Field(
        default=None, description="Sign-in provider from server-controlled app_metadata."
    )
    token_expires_at: datetime = Field(description="When the presented access token expires (UTC).")
