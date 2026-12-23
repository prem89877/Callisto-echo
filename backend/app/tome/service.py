"""TOME task service: owner-scoped queries, atomic history, idempotency and versioning.

Every mutation writes the task and its history row in one transaction and commits once.
"""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any, Literal, TypeVar, cast

from sqlalchemy import case, delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.exc import StaleDataError

from app.core.exceptions import AppError
from app.db.models.user_data import Task
from app.security.ownership import get_owned, owned_select
from app.tome.models import (
    Category,
    SavedFilter,
    SyncConflict,
    SyncState,
    Tag,
    TaskHistory,
    TaskLink,
    TaskTag,
)
from app.tome.schemas import (
    HistoryOut,
    LinkedTaskCreate,
    TaskCreate,
    TaskFilter,
    TaskOut,
    TaskUpdate,
)

Named = TypeVar("Named", bound=Category | Tag)
Action = Literal["complete", "archive", "unarchive", "delete", "restore"]

_SOURCE_LABELS = {
    "gmail_message": "Gmail",
    "gmail_thread": "Gmail",
    "drive_file": "Google Drive",
    "calendar_event": "Google Calendar",
}
# Free text is never copied into history; only the fact that it changed.
_REDACTED = {"title", "description"}
_NOT_NULL = {"title", "status", "priority", "tag_ids"}


def _not_found(what: str = "Task") -> AppError:
    return AppError(f"{what} not found.", status_code=404, code="not_found")


def _conflict(message: str, code: str) -> AppError:
    return AppError(message, status_code=409, code=code)


def _plain(value: Any) -> Any:
    return value if value is None or isinstance(value, (str, int, list)) else str(value)


def _fingerprint(data: TaskCreate) -> str:
    body = data.model_dump(mode="json")
    body["tag_ids"] = sorted(set(body["tag_ids"]))
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


class TomeService:
    def __init__(self, session: AsyncSession, user_id: uuid.UUID) -> None:
        self.session = session
        self.user_id = user_id

    # --- helpers ----------------------------------------------------------------------

    async def _commit(self) -> None:
        try:
            await self.session.commit()
        except (IntegrityError, StaleDataError):
            await self.session.rollback()
            raise _conflict("The item changed or already exists.", "conflict") from None

    async def _task(self, task_id: uuid.UUID) -> Task:
        task = await get_owned(self.session, Task, task_id, self.user_id)
        if task is None:
            raise _not_found()
        return task

    async def _link(self, task_id: uuid.UUID) -> TaskLink | None:
        query = owned_select(TaskLink, self.user_id).where(TaskLink.task_id == task_id)
        return (await self.session.execute(query)).scalar_one_or_none()

    async def get_link(self, task_id: uuid.UUID) -> TaskLink | None:
        return await self._link(task_id)

    async def list_sync_states(self) -> list[SyncState]:
        query = owned_select(SyncState, self.user_id).order_by(SyncState.resource, SyncState.id)
        return list((await self.session.execute(query)).scalars())

    async def list_conflicts(self, limit: int, offset: int) -> list[SyncConflict]:
        query = (
            owned_select(SyncConflict, self.user_id)
            .where(SyncConflict.status == "open")
            .order_by(SyncConflict.created_at, SyncConflict.id)
            .limit(limit)
            .offset(offset)
        )
        return list((await self.session.execute(query)).scalars())

    async def resolve_conflict(
        self, conflict_id: uuid.UUID, status: Literal["acknowledged", "dismissed"]
    ) -> SyncConflict:
        """Records the person's decision only; no data is changed on either side."""
        row = await get_owned(self.session, SyncConflict, conflict_id, self.user_id)
        if row is None:
            raise _not_found("Conflict")
        if row.status == "open":
            row.status, row.resolved_at = status, datetime.now(UTC)
            await self._commit()
        return row

    async def _tag_ids(self, task_id: uuid.UUID) -> list[uuid.UUID]:
        query = (
            select(TaskTag.tag_id)
            .where(TaskTag.user_id == self.user_id, TaskTag.task_id == task_id)
            .order_by(TaskTag.tag_id)
        )
        return list((await self.session.execute(query)).scalars())

    async def _check_refs(
        self, category_id: uuid.UUID | None, tag_ids: list[uuid.UUID]
    ) -> None:
        if category_id and not await get_owned(self.session, Category, category_id, self.user_id):
            raise _not_found("Category")
        if tag_ids:
            query = owned_select(Tag, self.user_id).where(Tag.id.in_(tag_ids))
            if len((await self.session.execute(query)).scalars().all()) != len(set(tag_ids)):
                raise _not_found("Tag")

    def _record(
        self,
        task: Task,
        event_type: str,
        action: str,
        changed: dict[str, Any],
        *,
        link: TaskLink | None = None,
        source: str = "user",
    ) -> None:
        self.session.add(
            TaskHistory(
                user_id=self.user_id,
                task_id=task.id,
                sequence=task.version,
                event_type=event_type,
                action=action,
                changed=changed,
                external_ref=None
                if link is None
                else {
                    "provider": link.provider,
                    "account_ref": link.account_ref,
                    "object_kind": link.object_kind,
                    "external_id": link.external_id,
                },
                content_hash=None if link is None else link.content_hash,
                source=source,
            )
        )

    def _out(self, task: Task, tag_ids: list[uuid.UUID], link: TaskLink | None) -> TaskOut:
        return TaskOut(
            task_uid=task.id,
            kind=task.kind,
            source_label=_SOURCE_LABELS[link.object_kind] if link else "Callisto",
            title=task.title,
            description=task.description,
            status=task.status,
            priority=task.priority,
            category_id=task.category_id,
            tag_ids=tag_ids,
            due_on=task.due_on,
            version=task.version,
            created_at=task.created_at,
            updated_at=task.updated_at,
            completed_at=task.completed_at,
            archived_at=task.archived_at,
            deleted_at=task.deleted_at,
            source_deleted=bool(link and link.external_deleted_at),
        )

    async def _view(self, task: Task) -> TaskOut:
        await self.session.refresh(task)
        return self._out(task, await self._tag_ids(task.id), await self._link(task.id))

    async def get(self, task_id: uuid.UUID) -> TaskOut:
        return await self._view(await self._task(task_id))

    # --- create -----------------------------------------------------------------------

    async def _replay(self, key: str, fingerprint: str) -> TaskOut | None:
        query = owned_select(Task, self.user_id).where(Task.create_key == key)
        task = (await self.session.execute(query)).scalar_one_or_none()
        if task is None:
            return None
        if task.create_fingerprint != fingerprint:
            raise _conflict("Idempotency key was used for another request.", "idempotency_conflict")
        return await self._view(task)

    async def create(self, data: TaskCreate, key: str) -> TaskOut:
        if (data.domain_ref_type is None) != (data.domain_ref_id is None):
            raise AppError("A domain reference needs both type and id.", status_code=422)
        fingerprint = _fingerprint(data)
        if existing := await self._replay(key, fingerprint):
            return existing
        await self._check_refs(data.category_id, data.tag_ids)
        task = Task(
            user_id=self.user_id,
            create_key=key,
            create_fingerprint=fingerprint,
            completed_at=datetime.now(UTC) if data.status == "completed" else None,
            **data.model_dump(exclude={"tag_ids"}),
        )
        try:
            await self._insert(task, data.tag_ids, None)
        except IntegrityError:
            await self.session.rollback()
            if existing := await self._replay(key, fingerprint):
                return existing
            raise _conflict("The task could not be created.", "conflict") from None
        return await self._view(task)

    async def _insert(
        self, task: Task, tag_ids: list[uuid.UUID], link: TaskLink | None
    ) -> None:
        self.session.add(task)
        await self.session.flush()
        for tag_id in set(tag_ids):
            self.session.add(TaskTag(task_id=task.id, tag_id=tag_id, user_id=self.user_id))
        if link is not None:
            link.task_id = task.id
            self.session.add(link)
        self._record(
            task,
            "created",
            "created",
            {"kind": task.kind, "status": task.status, "priority": task.priority},
            link=link,
        )
        await self.session.commit()

    async def _find_link(self, data: LinkedTaskCreate) -> TaskLink | None:
        query = owned_select(TaskLink, self.user_id).where(
            TaskLink.provider == "google",
            TaskLink.account_ref == data.account_ref,
            TaskLink.object_kind == data.object_kind,
            TaskLink.external_id == data.external_id,
        )
        return (await self.session.execute(query)).scalar_one_or_none()

    async def link_google(self, data: LinkedTaskCreate) -> TaskOut:
        """Idempotent per external object. The caller must have verified the reference."""
        if found := await self._find_link(data):
            return await self.get(found.task_id)
        await self._check_refs(data.category_id, data.tag_ids)
        task = Task(
            user_id=self.user_id,
            kind="google_linked",
            title=None,
            status=data.status,
            priority=data.priority,
            category_id=data.category_id,
            completed_at=datetime.now(UTC) if data.status == "completed" else None,
        )
        link = TaskLink(
            user_id=self.user_id,
            provider="google",
            account_ref=data.account_ref,
            object_kind=data.object_kind,
            external_id=data.external_id,
            content_hash=data.content_hash,
        )
        try:
            await self._insert(task, data.tag_ids, link)
        except IntegrityError:
            await self.session.rollback()
            if found := await self._find_link(data):
                return await self.get(found.task_id)
            raise _conflict("The item could not be linked.", "conflict") from None
        return await self._view(task)

    async def apply_external_change(
        self,
        task_id: uuid.UUID,
        event_type: Literal["updated", "deleted", "synchronized"],
        content_hash: str | None,
        changed_at: datetime,
    ) -> bool:
        """Record sync metadata supplied by a trusted component (not exposed over HTTP).

        Returns ``False`` for duplicates and for events older than the stored one.
        """
        task = await self._task(task_id)
        link = await self._link(task_id)
        if link is None:
            raise _not_found("Linked item")
        if link.source_changed_at and _utc(changed_at) <= _utc(link.source_changed_at):
            return False
        new_hash = content_hash or link.content_hash
        deleted = event_type == "deleted"
        same = new_hash == link.content_hash and deleted == bool(link.external_deleted_at)
        link.source_changed_at = changed_at
        if same:
            await self._commit()
            return False
        link.content_hash = new_hash
        link.external_deleted_at = changed_at if deleted else None
        task.updated_at = datetime.now(UTC)
        await self.session.flush()
        self._record(task, event_type, "external_change", {}, link=link, source="sync")
        await self._commit()
        return True

    # --- update and lifecycle ---------------------------------------------------------

    async def update(self, task_id: uuid.UUID, data: TaskUpdate) -> TaskOut:
        task = await self._task(task_id)
        if task.deleted_at:
            raise _conflict("Restore the task before changing it.", "task_deleted")
        wanted = data.model_dump(exclude_unset=True, exclude={"expected_version"})
        if any(wanted[name] is None for name in _NOT_NULL & wanted.keys()):
            raise AppError("This field cannot be empty.", status_code=422)
        if task.kind != "internal" and {"title", "description", "due_on"} & wanted.keys():
            raise AppError("Edit this content in Google.", status_code=422, code="google_owned")
        old_tags = await self._tag_ids(task_id)
        new_tags = sorted(set(wanted.pop("tag_ids"))) if "tag_ids" in wanted else None
        changes = {k: v for k, v in wanted.items() if getattr(task, k) != v}
        tags_changed = new_tags is not None and new_tags != old_tags
        if not changes and not tags_changed:
            return await self._view(task)  # retried request: no new history
        if task.version != data.expected_version:
            raise _conflict("The task was changed elsewhere.", "version_conflict")
        await self._check_refs(changes.get("category_id"), new_tags or [])

        changed: dict[str, Any] = {
            k: "changed" if k in _REDACTED else [_plain(getattr(task, k)), _plain(v)]
            for k, v in changes.items()
        }
        # Tags first: this query autoflushes, so the task must not be modified yet.
        if tags_changed and new_tags is not None:
            await self.session.execute(
                delete(TaskTag).where(TaskTag.user_id == self.user_id, TaskTag.task_id == task_id)
            )
            for tag_id in new_tags:
                self.session.add(TaskTag(task_id=task_id, tag_id=tag_id, user_id=self.user_id))
            changed["tag_ids"] = [[str(t) for t in old_tags], [str(t) for t in new_tags]]
        for name, value in changes.items():
            setattr(task, name, value)
        if "status" in changes:
            task.completed_at = datetime.now(UTC) if task.status == "completed" else None
        action = "updated"
        if "status" in changes:
            action = "completed" if task.status == "completed" else "status_changed"
        elif {"priority", "category_id", "tag_ids"} >= changed.keys():
            action = "organization_changed"
        await self._save(task, "updated", action, changed)
        return await self._view(task)

    async def _save(
        self, task: Task, event_type: str, action: str, changed: dict[str, Any]
    ) -> None:
        task.updated_at = datetime.now(UTC)
        try:
            await self.session.flush()  # bumps the version, fails if it moved
            self._record(task, event_type, action, changed, link=await self._link(task.id))
            await self.session.commit()
        except (IntegrityError, StaleDataError):
            await self.session.rollback()
            raise _conflict("The task was changed elsewhere.", "version_conflict") from None

    async def act(self, task_id: uuid.UUID, action: Action, expected_version: int) -> TaskOut:
        task = await self._task(task_id)
        done = {
            "complete": task.status == "completed",
            "archive": task.archived_at is not None,
            "unarchive": task.archived_at is None,
            "delete": task.deleted_at is not None,
            "restore": task.deleted_at is None,
        }[action]
        if done:
            return await self._view(task)
        if task.deleted_at and action != "restore":
            raise _conflict("Restore the task before changing it.", "task_deleted")
        if task.version != expected_version:
            raise _conflict("The task was changed elsewhere.", "version_conflict")
        now = datetime.now(UTC)
        event_type, history_action = "updated", f"{action}d"
        if action == "complete":
            changed: dict[str, Any] = {"status": [task.status, "completed"]}
            task.status, task.completed_at = "completed", now
        elif action in ("archive", "unarchive"):
            task.archived_at = now if action == "archive" else None
            changed = {"archived": action == "archive"}
        else:  # soft delete only; permanent purge policy is NOT_SPECIFIED_IN_DOCUMENT
            task.deleted_at = now if action == "delete" else None
            changed = {"deleted": action == "delete"}
            event_type = "deleted" if action == "delete" else "updated"
        await self._save(task, event_type, history_action, changed)
        return await self._view(task)

    # --- listing and history ----------------------------------------------------------

    async def list_tasks(self, f: TaskFilter, limit: int, offset: int) -> tuple[list[TaskOut], int]:
        query = owned_select(Task, self.user_id)
        if f.state == "deleted":
            query = query.where(Task.deleted_at.is_not(None))
        elif f.state == "archived":
            query = query.where(Task.deleted_at.is_(None), Task.archived_at.is_not(None))
        else:
            query = query.where(Task.deleted_at.is_(None), Task.archived_at.is_(None))
        if f.status:
            query = query.where(Task.status.in_(f.status))
        if f.priority:
            query = query.where(Task.priority.in_(f.priority))
        if f.category_id:
            query = query.where(Task.category_id == f.category_id)
        if f.kind:
            query = query.where(Task.kind == f.kind)
        if f.due_from:
            query = query.where(Task.due_on >= f.due_from)
        if f.due_to:
            query = query.where(Task.due_on <= f.due_to)
        if f.tag_id:
            tagged = select(TaskTag.task_id).where(
                TaskTag.user_id == self.user_id, TaskTag.tag_id == f.tag_id
            )
            query = query.where(Task.id.in_(tagged))
        total = await self.session.scalar(select(func.count()).select_from(query.subquery()))

        column: Any = (
            case({"low": 0, "normal": 1, "high": 2, "urgent": 3}, value=Task.priority)
            if f.sort == "priority"
            else getattr(Task, f.sort)
        )
        direction = column.asc() if f.order == "asc" else column.desc()
        query = query.order_by(direction.nulls_last(), Task.id).limit(limit).offset(offset)
        tasks = list((await self.session.execute(query)).scalars())

        ids = [t.id for t in tasks]
        tags: dict[uuid.UUID, list[uuid.UUID]] = {i: [] for i in ids}
        links: dict[uuid.UUID, TaskLink] = {}
        if ids:
            tag_query = owned_select(TaskTag, self.user_id).where(TaskTag.task_id.in_(ids))
            for row in (await self.session.execute(tag_query.order_by(TaskTag.tag_id))).scalars():
                tags[row.task_id].append(row.tag_id)
            link_query = owned_select(TaskLink, self.user_id).where(TaskLink.task_id.in_(ids))
            for link in (await self.session.execute(link_query)).scalars():
                links[link.task_id] = link
        return [self._out(t, tags[t.id], links.get(t.id)) for t in tasks], total or 0

    async def history(self, task_id: uuid.UUID, limit: int, offset: int) -> list[HistoryOut]:
        await self._task(task_id)
        query = (
            owned_select(TaskHistory, self.user_id)
            .where(TaskHistory.task_id == task_id)
            .order_by(TaskHistory.sequence)
            .limit(limit)
            .offset(offset)
        )
        return [
            HistoryOut.model_validate(row, from_attributes=True)
            for row in (await self.session.execute(query)).scalars()
        ]

    # --- categories, tags, saved filters ----------------------------------------------

    async def list_owned(self, model: type[Named]) -> list[Named]:
        query = owned_select(model, self.user_id).order_by(model.name_key, model.id)
        return list((await self.session.execute(query)).scalars())

    async def create_named(self, model: type[Named], name: str) -> Named:
        """Idempotent: names are unique per user, ignoring case."""
        query = owned_select(model, self.user_id).where(model.name_key == name.casefold())
        if existing := (await self.session.execute(query)).scalar_one_or_none():
            return existing
        row = cast(Named, model(user_id=self.user_id, name=name, name_key=name.casefold()))
        self.session.add(row)
        await self._commit()
        return row

    async def rename(self, model: type[Named], item_id: uuid.UUID, name: str) -> Named:
        row = await get_owned(self.session, model, item_id, self.user_id)
        if row is None:
            raise _not_found("Item")
        row.name, row.name_key = name, name.casefold()
        await self._commit()
        return row

    async def delete_named(self, model: type[Named], item_id: uuid.UUID) -> None:
        """Detach from every task (with history) and remove, in one transaction."""
        row = await get_owned(self.session, model, item_id, self.user_id)
        if row is None:
            raise _not_found("Item")
        if model is Category:
            query = owned_select(Task, self.user_id).where(Task.category_id == item_id)
        else:
            tagged = select(TaskTag.task_id).where(
                TaskTag.user_id == self.user_id, TaskTag.tag_id == item_id
            )
            query = owned_select(Task, self.user_id).where(Task.id.in_(tagged))
        tasks = list((await self.session.execute(query)).scalars())
        if model is Tag:
            await self.session.execute(
                delete(TaskTag).where(TaskTag.user_id == self.user_id, TaskTag.tag_id == item_id)
            )
        now = datetime.now(UTC)
        for task in tasks:
            if model is Category:
                task.category_id = None
            task.updated_at = now
        try:
            await self.session.flush()
        except StaleDataError:
            await self.session.rollback()
            raise _conflict("The task was changed elsewhere.", "version_conflict") from None
        for task in tasks:
            field = "category_id" if model is Category else "tag_ids"
            self._record(task, "updated", "organization_changed", {field: "removed"})
        await self.session.delete(row)
        await self._commit()

    async def list_filters(self) -> list[SavedFilter]:
        query = owned_select(SavedFilter, self.user_id).order_by(SavedFilter.name_key)
        return list((await self.session.execute(query)).scalars())

    async def get_filter(self, filter_id: uuid.UUID) -> SavedFilter:
        row = await get_owned(self.session, SavedFilter, filter_id, self.user_id)
        if row is None:
            raise _not_found("Saved filter")
        return row

    async def save_filter(
        self, name: str, criteria: TaskFilter, filter_id: uuid.UUID | None = None
    ) -> SavedFilter:
        data = criteria.model_dump(mode="json", exclude_defaults=True)
        if filter_id is None:
            row = SavedFilter(
                user_id=self.user_id, name=name, name_key=name.casefold(), criteria=data
            )
            self.session.add(row)
        else:
            row = await self.get_filter(filter_id)
            row.name, row.name_key, row.criteria = name, name.casefold(), data
            row.updated_at = datetime.now(UTC)
        await self._commit()
        return row

    async def delete_filter(self, filter_id: uuid.UUID) -> None:
        await self.session.delete(await self.get_filter(filter_id))
        await self._commit()
