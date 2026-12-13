"""Backend-controlled absolute 30-minute email verification windows for eligible SECRET reads."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.security import EmailOtpChallenge, SensitiveVerification

WINDOW = timedelta(minutes=30)
OTP_TTL = timedelta(minutes=5)
MAX_ATTEMPTS = 5


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _digest(code: str, secret: str, challenge_id: uuid.UUID) -> str:
    return hmac.new(secret.encode(), f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


def generate_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


async def create_challenge(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    secret: str,
    now: datetime | None = None,
) -> tuple[EmailOtpChallenge, str]:
    now = now or datetime.now(UTC)
    code = generate_code()
    row = EmailOtpChallenge(
        user_id=user_id,
        session_id=session_id,
        code_digest="",
        expires_at=now + OTP_TTL,
        attempts=0,
        used_at=None,
    )
    session.add(row)
    await session.flush()
    row.code_digest = _digest(code, secret, row.id)
    return row, code


async def verify_code(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    challenge_id: uuid.UUID,
    code: str,
    secret: str,
    now: datetime | None = None,
) -> SensitiveVerification | None:
    now = now or datetime.now(UTC)
    row = await session.scalar(
        select(EmailOtpChallenge)
        .where(
            EmailOtpChallenge.id == challenge_id,
            EmailOtpChallenge.user_id == user_id,
            EmailOtpChallenge.session_id == session_id,
        )
        .with_for_update()
    )
    if (
        row is None
        or row.used_at is not None
        or _aware(row.expires_at) <= now
        or row.attempts >= MAX_ATTEMPTS
    ):
        return None
    row.attempts += 1
    expected = _digest(code, secret, row.id)
    if not hmac.compare_digest(row.code_digest, expected):
        if row.attempts >= MAX_ATTEMPTS:
            row.used_at = now
        return None
    row.used_at = now
    # One absolute window per successful challenge; access never extends it.
    record = SensitiveVerification(
        user_id=user_id,
        session_id=session_id,
        verified_at=now,
        expires_at=now + WINDOW,
        status="ACTIVE",
        verification_method="email_otp",
        verification_reference=str(row.id),
        audit_metadata={},
    )
    session.add(record)
    await session.flush()
    return record


async def active_verification(
    session: AsyncSession, *, user_id: uuid.UUID, session_id: uuid.UUID, now: datetime | None = None
) -> SensitiveVerification | None:
    now = now or datetime.now(UTC)
    await session.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
    await session.execute(
        update(SensitiveVerification)
        .where(
            SensitiveVerification.user_id == user_id,
            SensitiveVerification.session_id == session_id,
            SensitiveVerification.status == "ACTIVE",
            SensitiveVerification.expires_at <= now,
        )
        .values(status="EXPIRED")
    )
    row = await session.scalar(
        select(SensitiveVerification)
        .where(
            SensitiveVerification.user_id == user_id,
            SensitiveVerification.session_id == session_id,
            SensitiveVerification.status == "ACTIVE",
            SensitiveVerification.expires_at > now,
        )
        .order_by(SensitiveVerification.verified_at.desc())
    )
    return row


async def revoke_session_verification(
    session: AsyncSession, *, user_id: uuid.UUID, session_id: uuid.UUID, now: datetime | None = None
) -> None:
    now = now or datetime.now(UTC)
    await session.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
    await session.execute(
        update(SensitiveVerification)
        .where(
            SensitiveVerification.user_id == user_id,
            SensitiveVerification.session_id == session_id,
            SensitiveVerification.status == "ACTIVE",
        )
        .values(status="REVOKED")
    )


async def revoke_user_verifications(
    session: AsyncSession, *, user_id: uuid.UUID, now: datetime | None = None
) -> None:
    now = now or datetime.now(UTC)
    await session.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
    await session.execute(
        update(SensitiveVerification)
        .where(SensitiveVerification.user_id == user_id, SensitiveVerification.status == "ACTIVE")
        .values(status="REVOKED")
    )
