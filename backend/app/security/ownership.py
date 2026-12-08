"""Ownership-scoped query helpers: every user-data read goes through ``user_id``.

Returning ``None`` for "not yours" (the API then answers 404) avoids revealing whether
another user's record exists.
"""

import uuid
from typing import Any, TypeVar

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

ModelT = TypeVar("ModelT")


def is_owner(owner_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    return owner_id == user_id


def owned_select(model: type[ModelT], user_id: uuid.UUID) -> Select[tuple[ModelT]]:
    """``SELECT ... FROM model WHERE model.user_id = :user_id`` (the model needs ``user_id``)."""
    column: Any = model.user_id  # type: ignore[attr-defined]
    return select(model).where(column == user_id)


async def get_owned(
    session: AsyncSession, model: type[ModelT], record_id: uuid.UUID, user_id: uuid.UUID
) -> ModelT | None:
    id_column: Any = model.id  # type: ignore[attr-defined]
    result = await session.execute(owned_select(model, user_id).where(id_column == record_id))
    return result.scalar_one_or_none()
