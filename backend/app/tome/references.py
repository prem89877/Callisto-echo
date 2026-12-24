"""References from a task to WORE Runs, SREM Occurrences and domain objects.

``task_uid``, ``run_id`` and ``occurrence_id`` are distinct: TOME never generates the other
two and stores only an opaque reference that the owning architecture verified. No domain
record is copied.
"""

import logging
import uuid
from typing import Literal

from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.db.models.user_data import Task
from app.security.ownership import get_owned, owned_select
from app.tome.models import TaskRef
from app.tome.ports import ReferenceResolverPort, ReferenceVerifierPort, RefState

logger = logging.getLogger("callisto.tome.references")

RefType = Literal["wore_run", "srem_occurrence"]


class ReferenceOut(BaseModel):
    """Type and availability only; raw identifiers stay server-side."""

    ref_type: str
    domain_type: str | None
    state: RefState


class ReferenceService:
    def __init__(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        verifier: ReferenceVerifierPort | None = None,
        resolver: ReferenceResolverPort | None = None,
    ) -> None:
        self.session = session
        self.user_id = user_id
        self.verifier = verifier
        self.resolver = resolver

    async def _task(self, task_id: uuid.UUID) -> Task:
        task = await get_owned(self.session, Task, task_id, self.user_id)
        if task is None or task.deleted_at:
            raise AppError("Task not found.", status_code=404, code="not_found")
        return task

    async def add(self, task_id: uuid.UUID, ref_type: RefType, ref_value: str) -> None:
        """Internal interface (no HTTP write route). Fails closed without a verifier."""
        await self._task(task_id)
        if self.verifier is None:
            raise AppError(
                "References are not available yet.",
                status_code=503,
                code="reference_contract_unavailable",
            )
        if not ref_value or len(ref_value) > 200:
            raise AppError("Invalid reference.", status_code=422, code="invalid_reference")
        if not await self.verifier.verify(self.user_id, ref_type, ref_value):
            raise AppError("This reference is not allowed.", status_code=403, code="forbidden")
        query = owned_select(TaskRef, self.user_id).where(
            TaskRef.task_id == task_id,
            TaskRef.ref_type == ref_type,
            TaskRef.ref_value == ref_value,
        )
        if (await self.session.execute(query)).scalar_one_or_none() is not None:
            return
        self.session.add(
            TaskRef(user_id=self.user_id, task_id=task_id, ref_type=ref_type, ref_value=ref_value)
        )
        try:
            await self.session.commit()
        except IntegrityError:
            await self.session.rollback()  # the same reference was added concurrently

    async def _state(self, ref_type: str, ref_value: str) -> RefState:
        if self.resolver is None:
            return "unverified"
        try:
            return await self.resolver.state(self.user_id, ref_type, ref_value)
        except Exception as exc:
            logger.warning("tome integration_failure port=resolver error=%s", type(exc).__name__)
            return "unavailable"

    async def list_refs(self, task_id: uuid.UUID) -> list[ReferenceOut]:
        task = await self._task(task_id)
        query = (
            owned_select(TaskRef, self.user_id)
            .where(TaskRef.task_id == task_id)
            .order_by(TaskRef.ref_type, TaskRef.id)
        )
        refs = [
            ReferenceOut(
                ref_type=r.ref_type,
                domain_type=None,
                state=await self._state(r.ref_type, r.ref_value),
            )
            for r in (await self.session.execute(query)).scalars()
        ]
        if task.domain_ref_type and task.domain_ref_id:
            refs.append(
                ReferenceOut(
                    ref_type="domain",
                    domain_type=task.domain_ref_type,
                    state=await self._state(task.domain_ref_type, task.domain_ref_id),
                )
            )
        return refs
