"""Database store. Every change commits at once, so intent survives a crash."""

import uuid
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.ledger import ActionLedgerEntry as E
from app.db.rls import attach_aasf_write_context
from app.ledger.core import DuplicateAction


def as_dict(row: E) -> dict:
    data = {c.name: getattr(row, c.name) for c in E.__table__.columns}
    data.update(action_id=str(row.action_id), user_id=str(row.user_id))
    return data


class DatabaseLedgerStore:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def create(self, record: dict) -> str:
        await attach_aasf_write_context(self.session)
        action_id = uuid.uuid4()
        self.session.add(
            E(**{**record, "action_id": action_id, "user_id": uuid.UUID(record["user_id"])})
        )
        try:
            await self.session.commit()  # unique indexes settle concurrent requests
        except IntegrityError:
            await self.session.rollback()
            raise DuplicateAction(
                "Action already recorded; reconcile it before any retry"
            ) from None
        return str(action_id)

    async def get(self, user_id: str, action_id: str) -> dict | None:
        row = (
            (
                await self.session.execute(
                    select(E)
                    .where(E.action_id == uuid.UUID(action_id), E.user_id == uuid.UUID(user_id))
                    .execution_options(populate_existing=True)
                )
            )
            .scalars()
            .first()
        )
        return as_dict(row) if row else None

    async def move(self, user_id: str, action_id: str, old: str, new: str, **values: Any) -> bool:
        await attach_aasf_write_context(self.session)
        result = await self.session.execute(
            update(E)
            .where(
                E.action_id == uuid.UUID(action_id), E.user_id == uuid.UUID(user_id), E.state == old
            )
            .values(state=new, **values),
            execution_options={"synchronize_session": False},
        )
        await self.session.commit()
        return cast("CursorResult[Any]", result).rowcount == 1

    async def recent(self, user_id: str, limit: int = 50) -> list[dict]:
        rows = await self.session.execute(
            select(E)
            .where(E.user_id == uuid.UUID(user_id))
            .order_by(E.created_at.desc())
            .limit(limit)
        )
        return [as_dict(r) for r in rows.scalars()]
