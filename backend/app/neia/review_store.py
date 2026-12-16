"""PostgreSQL store for CIMS capability reviews (Integration decisions 2 and 3).

Two things live here:

* ``DatabaseCapabilityReviewStore``: the READ side the ``ReviewedCapabilityHandler`` uses. It
  returns only rows whose status is ``reviewed``; the handler still checks the 90-day age,
  the reviewer and the origin itself.
* Administrator operations (``create_review``, ``update_review``, ``approve_review``,
  ``expire_review``, ``expire_stale_reviews``). They run on the backend's own database
  session, because ``cims_capability_reviews`` is closed to signed-in users by RLS. Who may
  call them is decided by the endpoint (``app/api/v1/endpoints/neia.py``), never here.

Rules enforced here:

* A row is ``reviewed`` only through ``approve_review``, which always writes ``reviewed_at``
  (now, UTC) and ``reviewed_by`` (the acting administrator). Nothing is reviewed automatically
  and no row is seeded.
* Changing a row's content sets it back to ``pending`` and clears the review. It has to be
  approved again, explicitly.
* ``expire_stale_reviews`` only moves ``reviewed`` rows older than the limit to ``expired``.
  It never renews, and it keeps ``reviewed_at`` / ``reviewed_by`` as history.
* Only one ``reviewed`` row per origin: approving a second one is a conflict, not a silent swap.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final
from urllib.parse import urlsplit

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.neia_capability_review import (
    AUTOMATION_VALUES,
    ROUTE_VALUES,
    CapabilityReviewRow,
)
from app.neia.capabilities import MAX_REVIEW_AGE, REVIEWED, CapabilityReview
from app.neia.security import NEIASecurityError, _normalize_http_origin

_PROVIDER_REF_RE: Final = re.compile(r"^cims:[A-Za-z0-9_.:-]{1,190}$")
_LIST_FIELDS: Final = (
    "allowed_operations",
    "restricted_operations",
    "required_authentication",
    "human_steps",
    "limitations",
)
_EDITABLE: Final = frozenset(
    {"provider_ref", "origin", "automation", "route", "policy_reference", *_LIST_FIELDS}
)
_MAX_LIST: Final = 50
_MAX_ITEM: Final = 200


class ReviewConflictError(RuntimeError):
    """Another reviewed record already exists for this origin."""


class ReviewNotFoundError(LookupError):
    pass


def _aware(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything is stored as UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def to_record(row: CapabilityReviewRow) -> CapabilityReview:
    return CapabilityReview(
        provider_ref=row.provider_ref,
        origin=row.origin,
        automation=row.automation,
        route=row.route,
        allowed_operations=tuple(row.allowed_operations),
        restricted_operations=tuple(row.restricted_operations),
        required_authentication=tuple(row.required_authentication),
        human_steps=tuple(row.human_steps),
        limitations=tuple(row.limitations),
        review_status=row.review_status,
        reviewed_at=_aware(row.reviewed_at),
        policy_reference=row.policy_reference,
        reviewed_by=row.reviewed_by,
    )


class DatabaseCapabilityReviewStore:
    """``CapabilityReviewStore`` on the backend's own (service-role) session factory."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = session_factory

    async def reviews_for_origin(self, origin: str) -> Sequence[CapabilityReview]:
        async with self._factory() as session:
            rows = (
                await session.execute(
                    select(CapabilityReviewRow).where(
                        CapabilityReviewRow.origin == origin,
                        CapabilityReviewRow.review_status == REVIEWED,
                    )
                )
            ).scalars()
            return [to_record(row) for row in rows]


def _origin(value: object) -> str:
    origin = _normalize_http_origin(value, error_code="REVIEW_ORIGIN_INVALID")
    parsed = urlsplit(str(value).strip())
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or "@" in parsed.netloc:
        raise NEIASecurityError("REVIEW_ORIGIN_INVALID")  # a bare origin only, never a URL
    return origin


def _strings(value: object, name: str) -> list[str]:
    if (
        not isinstance(value, (list, tuple))
        or len(value) > _MAX_LIST
        or not all(isinstance(item, str) and 0 < len(item) <= _MAX_ITEM for item in value)
    ):
        raise NEIASecurityError(f"REVIEW_{name.upper()}_INVALID")
    return list(value)


def _clean(changes: Mapping[str, Any]) -> dict[str, Any]:
    """Validate administrator input. Raises ``NEIASecurityError`` with a fixed code."""
    unknown = set(changes) - _EDITABLE
    if unknown:
        raise NEIASecurityError("REVIEW_FIELD_NOT_EDITABLE")  # status/reviewer are never input
    clean: dict[str, Any] = {}
    for name, value in changes.items():
        if name == "origin":
            clean[name] = _origin(value)
        elif name == "provider_ref":
            if not isinstance(value, str) or not _PROVIDER_REF_RE.match(value):
                raise NEIASecurityError("REVIEW_PROVIDER_REF_INVALID")
            clean[name] = value
        elif name == "automation":
            if value not in AUTOMATION_VALUES:
                raise NEIASecurityError("REVIEW_AUTOMATION_INVALID")
            clean[name] = value
        elif name == "route":
            if value not in ROUTE_VALUES:
                raise NEIASecurityError("REVIEW_ROUTE_INVALID")
            clean[name] = value
        elif name == "policy_reference":
            if value is not None and (not isinstance(value, str) or not 0 < len(value) <= 300):
                raise NEIASecurityError("REVIEW_POLICY_REFERENCE_INVALID")
            clean[name] = value
        else:
            clean[name] = _strings(value, name)
    return clean


async def get_review(session: AsyncSession, review_id: uuid.UUID) -> CapabilityReviewRow:
    row = await session.get(CapabilityReviewRow, review_id)
    if row is None:
        raise ReviewNotFoundError(str(review_id))
    return row


async def list_reviews(session: AsyncSession, *, limit: int = 100) -> list[CapabilityReviewRow]:
    rows = await session.execute(
        select(CapabilityReviewRow).order_by(CapabilityReviewRow.created_at.desc()).limit(limit)
    )
    return list(rows.scalars())


async def create_review(session: AsyncSession, fields: Mapping[str, Any]) -> CapabilityReviewRow:
    """New record. Always ``pending`` with no reviewer: it grants nothing until approved."""
    required = {"provider_ref", "origin", "automation", "route"}
    if not required <= set(fields):
        raise NEIASecurityError("REVIEW_FIELD_MISSING")
    clean = _clean(fields)
    row = CapabilityReviewRow(
        id=uuid.uuid4(),
        review_status="pending",
        reviewed_at=None,
        reviewed_by=None,
        **{name: [] for name in _LIST_FIELDS},
    )
    for name, value in clean.items():
        setattr(row, name, value)
    session.add(row)
    await session.commit()
    return row


async def update_review(
    session: AsyncSession, review_id: uuid.UUID, changes: Mapping[str, Any]
) -> CapabilityReviewRow:
    """Edit a record. Any edit voids the earlier review: back to ``pending``, no reviewer."""
    clean = _clean(changes)
    if not clean:
        raise NEIASecurityError("REVIEW_NO_CHANGES")
    row = await get_review(session, review_id)
    for name, value in clean.items():
        setattr(row, name, value)
    row.review_status = "pending"
    row.reviewed_at = None
    row.reviewed_by = None
    await session.commit()
    return row


async def approve_review(
    session: AsyncSession, review_id: uuid.UUID, *, reviewer: uuid.UUID, now: datetime | None = None
) -> CapabilityReviewRow:
    """The only way a record becomes ``reviewed`` (also the explicit re-review of an old one)."""
    row = await get_review(session, review_id)
    row.review_status = REVIEWED
    row.reviewed_at = (now or datetime.now(UTC)).astimezone(UTC)
    row.reviewed_by = reviewer
    origin = row.origin  # rollback expires the row; reading it then would need I/O
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise ReviewConflictError(origin) from None
    return row


async def expire_review(session: AsyncSession, review_id: uuid.UUID) -> CapabilityReviewRow:
    row = await get_review(session, review_id)
    row.review_status = "expired"
    await session.commit()
    return row


async def expire_stale_reviews(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    now: datetime | None = None,
) -> int:
    """Mark ``reviewed`` rows older than 90 days (or without a review time) as ``expired``.

    Returns the number of rows changed. Never renews anything. The lookup handler checks the
    age on its own, so this job running late changes nothing about what is allowed.
    """
    cutoff = (now or datetime.now(UTC)).astimezone(UTC) - MAX_REVIEW_AGE
    async with session_factory() as session:
        result = await session.execute(
            update(CapabilityReviewRow)
            .where(
                CapabilityReviewRow.review_status == REVIEWED,
                (CapabilityReviewRow.reviewed_at.is_(None))
                | (CapabilityReviewRow.reviewed_at <= cutoff),
            )
            .values(review_status="expired")
            .execution_options(synchronize_session=False)
        )
        await session.commit()
        return int(getattr(result, "rowcount", 0) or 0)
