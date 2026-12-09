"""Sensitive routes learn email confirmation from Supabase, never from the token."""

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from app.api.deps import get_sensitive_user
from app.auth.models import AuthenticatedUser
from app.core.exceptions import AppError

USER_ID = uuid.uuid4()


class FakeAuth:
    def __init__(self, result: dict[str, Any] | None) -> None:
        self.result = result

    async def get_session_user(self, token: str) -> dict[str, Any] | None:
        return self.result


def make_user() -> AuthenticatedUser:
    return AuthenticatedUser(
        id=USER_ID,
        email="ada@example.com",
        email_verified=False,
        role="authenticated",
        session_id=uuid.uuid4(),
        token_expires_at=datetime.now(UTC),
    )


def resolve(result: dict[str, Any] | None) -> AuthenticatedUser:
    return asyncio.run(
        get_sensitive_user("token", make_user(), FakeAuth(result))  # type: ignore[arg-type]
    )


def test_confirmed_email_from_supabase_marks_user_verified() -> None:
    user = resolve({"id": str(USER_ID), "email_confirmed_at": "2026-12-01T00:00:00Z"})

    assert user.email_verified is True


def test_unconfirmed_email_stays_unverified() -> None:
    assert resolve({"id": str(USER_ID)}).email_verified is False


def test_other_users_record_is_ignored() -> None:
    other = {"id": str(uuid.uuid4()), "email_confirmed_at": "2026-12-01T00:00:00Z"}

    assert resolve(other).email_verified is False


def test_user_metadata_claim_is_never_trusted() -> None:
    forged = {"id": str(USER_ID), "user_metadata": {"email_verified": True}}

    assert resolve(forged).email_verified is False


def test_revoked_session_is_rejected() -> None:
    with pytest.raises(AppError) as info:
        resolve(None)

    assert info.value.status_code == 401
