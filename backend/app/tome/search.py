"""Unified task search: PostgreSQL FTS + trigram over TOME tasks and consented sidecar metadata.

Every arm of the query is owner-scoped before ranking. Gmail/Drive/Calendar text is searched
and shown only while AASF allows it and consent covers that account and object kind.

Tested limitations (Hindi/Hinglish): the 'simple' text configuration does no stemming and no
transliteration, so "kharidna" does not find "kharidunga" by FTS (trigram may, partially) and
Latin "doodh" never finds Devanagari "दूध". SQLite (tests only) has no FTS or fuzzy matching.
"""

import logging
import time
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import (
    ColumnElement,
    and_,
    case,
    false,
    func,
    literal,
    literal_column,
    or_,
    select,
    text,
    union,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.db.models.user_data import Task
from app.security.ownership import owned_select
from app.security.redaction import redact_text
from app.tome.models import (
    Category,
    SearchMetadata,
    SyncState,
    Tag,
    TaskLink,
    TaskTag,
)
from app.tome.ports import (
    AislClassifierPort,
    AuthorizationPort,
    CimsContentPort,
    ConsentPort,
    authorized,
)
from app.tome.schemas import Priority, Status

logger = logging.getLogger("callisto.tome.search")

Source = Literal["callisto", "gmail", "drive", "calendar"]
Freshness = Literal["local", "fresh", "stale", "unavailable", "source_deleted", "unknown"]

SOURCE_KINDS: dict[str, tuple[str, ...]] = {
    "gmail": ("gmail_message", "gmail_thread"),
    "drive": ("drive_file",),
    "calendar": ("calendar_event",),
}
_KIND_SOURCE = {kind: source for source, kinds in SOURCE_KINDS.items() for kind in kinds}
_LABELS = {
    "callisto": "Callisto",
    "gmail": "Gmail",
    "drive": "Google Drive",
    "calendar": "Google Calendar",
}
# Freshness window is NOT_SPECIFIED_IN_DOCUMENT; 24h is an implementation default.
STALE_AFTER = timedelta(hours=24)
WORD_SIMILARITY = "0.4"
# Must match the expression indexes in migration 0042.
_TASK_DOC = "(coalesce(tasks.title, '') || ' ' || coalesce(tasks.description, ''))"
_META_DOC = "(coalesce(tome_search_metadata.title, ''))"


class SearchQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    q: str | None = Field(default=None, max_length=200)
    source: list[Source] | None = None
    status: list[Status] | None = None
    priority: list[Priority] | None = None
    category_id: uuid.UUID | None = None
    tag_id: uuid.UUID | None = None
    due_from: date | None = None
    due_to: date | None = None
    created_from: datetime | None = None
    created_to: datetime | None = None
    updated_from: datetime | None = None
    updated_to: datetime | None = None
    state: Literal["active", "archived"] = "active"
    sort: Literal["relevance", "updated_at", "created_at", "due_on", "priority"] = "relevance"
    order: Literal["asc", "desc"] = "desc"
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=100_000)


class SearchItem(BaseModel):
    """No external ids or account references; the stored link remains the source reference."""

    task_uid: uuid.UUID
    source: Source
    source_label: str
    object_kind: str | None
    title: str | None
    snippet: str | None
    status: str
    priority: str
    due_on: date | None
    updated_at: datetime
    freshness: Freshness


class SearchPage(BaseModel):
    items: list[SearchItem]
    total: int
    limit: int
    offset: int
    google_metadata_searched: bool
    sources_unavailable: list[str]


def clean_query(value: str | None) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in value or "").split())


def _like(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


class SearchService:
    def __init__(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        authorizer: AuthorizationPort | None = None,
        consent: ConsentPort | None = None,
        aisl: AislClassifierPort | None = None,
    ) -> None:
        self.session = session
        self.user_id = user_id
        self.authorizer = authorizer
        self.consent = consent
        self.aisl = aisl

    async def _permitted(self) -> set[tuple[str, str]]:
        if self.consent is None or not await authorized(
            self.authorizer, self.user_id, "task.search.google"
        ):
            return set()
        try:
            return await self.consent.permitted(self.user_id)
        except Exception as exc:
            logger.warning("tome integration_failure port=consent error=%s", type(exc).__name__)
            return set()

    async def index_metadata(self, task_id: uuid.UUID, title: str) -> bool:
        """Store a linked object's title only with consent and an AISL "clear" signal.

        Anything else removes what was stored before. Never accepts content.
        """
        link = (
            await self.session.execute(
                owned_select(TaskLink, self.user_id).where(TaskLink.task_id == task_id)
            )
        ).scalar_one_or_none()
        if link is None:
            raise AppError("Linked item not found.", status_code=404, code="not_found")
        allowed = (link.account_ref, link.object_kind) in await self._permitted()
        if allowed and self.aisl is not None:
            try:
                allowed = await self.aisl.classify(self.user_id, title) == "clear"
            except Exception as exc:
                logger.warning("tome integration_failure port=aisl error=%s", type(exc).__name__)
                allowed = False
        else:
            allowed = False
        row = (
            await self.session.execute(
                owned_select(SearchMetadata, self.user_id).where(SearchMetadata.task_id == task_id)
            )
        ).scalar_one_or_none()
        if not allowed:
            if row is not None:
                await self.session.delete(row)
                await self.session.commit()
            return False
        if row is None:
            row = SearchMetadata(user_id=self.user_id, task_id=task_id, title="")
            self.session.add(row)
        row.title = redact_text(title)[:300]
        row.indexed_at = datetime.now(UTC)
        await self.session.commit()
        return True

    async def fetch_source_content(
        self, task_id: uuid.UUID, cims: CimsContentPort | None
    ) -> str | None:
        """On-demand full content; never stored. None when anything is missing or refused."""
        link = (
            await self.session.execute(
                owned_select(TaskLink, self.user_id).where(TaskLink.task_id == task_id)
            )
        ).scalar_one_or_none()
        if (
            link is None
            or link.external_deleted_at
            or cims is None
            or self.aisl is None
            or (link.account_ref, link.object_kind) not in await self._permitted()
        ):
            return None
        try:
            content = await cims.fetch(
                self.user_id, link.account_ref, link.object_kind, link.external_id
            )
            if await self.aisl.classify(self.user_id, content) != "clear":
                return None
        except Exception as exc:
            logger.warning("tome integration_failure port=cims error=%s", type(exc).__name__)
            return None
        return content

    async def search(self, query: SearchQuery) -> SearchPage:
        started = time.monotonic()
        needle = clean_query(query.q)
        permitted = await self._permitted()
        postgres = self.session.get_bind().dialect.name == "postgresql"
        visible: ColumnElement[bool] = (
            or_(
                *(
                    and_(TaskLink.account_ref == account, TaskLink.object_kind == kind)
                    for account, kind in sorted(permitted)
                )
            )
            if permitted
            else false()
        )
        # Metadata the caller may currently see, always owner-scoped.
        meta_ids = (
            select(SearchMetadata.task_id)
            .join(
                TaskLink,
                and_(
                    TaskLink.task_id == SearchMetadata.task_id,
                    TaskLink.user_id == SearchMetadata.user_id,
                ),
            )
            .where(
                SearchMetadata.user_id == self.user_id, TaskLink.user_id == self.user_id, visible
            )
        )
        stmt = (
            select(Task, TaskLink, SearchMetadata.title)
            .outerjoin(
                TaskLink, and_(TaskLink.task_id == Task.id, TaskLink.user_id == self.user_id)
            )
            .outerjoin(
                SearchMetadata,
                and_(
                    SearchMetadata.task_id == Task.id,
                    SearchMetadata.user_id == self.user_id,
                    visible,
                ),
            )
            .where(Task.user_id == self.user_id, Task.deleted_at.is_(None))
        )
        stmt = stmt.where(
            Task.archived_at.is_not(None)
            if query.state == "archived"
            else Task.archived_at.is_(None)
        )
        stmt = self._filters(stmt, query)

        score: ColumnElement[Any] = literal(0)
        if needle:
            if postgres:
                await self.session.execute(
                    text("SELECT set_config('pg_trgm.word_similarity_threshold', :v, true)"),
                    {"v": WORD_SIMILARITY},
                )
            task_match, task_score = self._match(_TASK_DOC, needle, postgres)
            meta_match, meta_score = self._match(_META_DOC, needle, postgres)
            label = _like(needle.casefold())
            tagged = (
                select(TaskTag.task_id)
                .join(Tag, and_(Tag.id == TaskTag.tag_id, Tag.user_id == TaskTag.user_id))
                .where(TaskTag.user_id == self.user_id, Tag.name_key.like(label, escape="\\"))
            )
            categorised = (
                select(Task.id)
                .join(
                    Category,
                    and_(Category.id == Task.category_id, Category.user_id == Task.user_id),
                )
                .where(Task.user_id == self.user_id, Category.name_key.like(label, escape="\\"))
            )
            matched = union(
                select(Task.id).where(Task.user_id == self.user_id, task_match),
                meta_ids.where(meta_match),
                tagged,
                categorised,
            )
            stmt = stmt.where(Task.id.in_(matched))
            score = func.coalesce(task_score, 0) + case(
                (SearchMetadata.task_id.is_not(None), func.coalesce(meta_score, 0)), else_=0
            )
            # A title match outranks the same text found only in a description.
            score = score + case((Task.title.ilike(label, escape="\\"), 1), else_=0)

        total = await self.session.scalar(select(func.count()).select_from(stmt.subquery()))
        column: Any = {
            "relevance": score if needle else Task.updated_at,
            "updated_at": Task.updated_at,
            "created_at": Task.created_at,
            "due_on": Task.due_on,
            "priority": case({"low": 0, "normal": 1, "high": 2, "urgent": 3}, value=Task.priority),
        }[query.sort]
        direction = column.asc() if query.order == "asc" else column.desc()
        stmt = (
            stmt.order_by(direction.nulls_last(), Task.updated_at.desc(), Task.id)
            .limit(query.limit)
            .offset(query.offset)
        )
        rows = (await self.session.execute(stmt)).all()

        states = {
            (s.account_ref, s.resource): s
            for s in (
                await self.session.execute(owned_select(SyncState, self.user_id))
            ).scalars()
        }
        items = [self._item(task, link, title, states) for task, link, title in rows]
        unavailable = sorted(
            {
                _LABELS[s.resource]
                for s in states.values()
                if s.status in ("blocked", "error", "waiting")
            }
        )
        # Counts and timings only: never the query text or any result text.
        logger.info(
            "tome search latency_ms=%d total=%d returned=%d stale=%d sources_unavailable=%d",
            (time.monotonic() - started) * 1000,
            total or 0,
            len(items),
            sum(i.freshness in ("stale", "unavailable") for i in items),
            len(unavailable),
        )
        return SearchPage(
            items=items,
            total=total or 0,
            limit=query.limit,
            offset=query.offset,
            google_metadata_searched=bool(permitted),
            sources_unavailable=unavailable,
        )

    def _match(
        self, document: str, needle: str, postgres: bool
    ) -> tuple[ColumnElement[bool], ColumnElement[Any]]:
        doc: ColumnElement[str] = literal_column(document)
        contains = doc.ilike(_like(needle), escape="\\")
        if postgres:
            config: ColumnElement[Any] = literal_column("'simple'::regconfig")
            vector = func.to_tsvector(config, doc)
            tsquery = func.plainto_tsquery(config, needle)
            match = or_(vector.op("@@")(tsquery), literal(needle).op("<%")(doc), contains)
            score = (
                2 * func.ts_rank(vector, tsquery)
                + func.word_similarity(needle, doc)
                + case((contains, 1), else_=0)
            )
            return match, score
        tokens = [doc.ilike(_like(t), escape="\\") for t in needle.split()]
        return and_(*tokens), case((contains, 2), (and_(*tokens), 1), else_=0)

    def _filters(self, stmt: Any, query: SearchQuery) -> Any:
        if query.source:
            kinds = [k for s in query.source for k in SOURCE_KINDS.get(s, ())]
            wanted: list[ColumnElement[bool]] = [TaskLink.object_kind.in_(kinds)] if kinds else []
            if "callisto" in query.source:
                wanted.append(TaskLink.id.is_(None))
            stmt = stmt.where(or_(*wanted))
        if query.status:
            stmt = stmt.where(Task.status.in_(query.status))
        if query.priority:
            stmt = stmt.where(Task.priority.in_(query.priority))
        if query.category_id:
            stmt = stmt.where(Task.category_id == query.category_id)
        if query.tag_id:
            stmt = stmt.where(
                Task.id.in_(
                    select(TaskTag.task_id).where(
                        TaskTag.user_id == self.user_id, TaskTag.tag_id == query.tag_id
                    )
                )
            )
        for column, low, high in (
            (Task.due_on, query.due_from, query.due_to),
            (Task.created_at, query.created_from, query.created_to),
            (Task.updated_at, query.updated_from, query.updated_to),
        ):
            if low is not None:
                stmt = stmt.where(column >= low)
            if high is not None:
                stmt = stmt.where(column <= high)
        return stmt

    def _item(
        self,
        task: Task,
        link: TaskLink | None,
        meta_title: str | None,
        states: dict[tuple[str, str], SyncState],
    ) -> SearchItem:
        source: Any = _KIND_SOURCE[link.object_kind] if link else "callisto"
        freshness: Freshness = "local"
        if link is not None:
            state = states.get((link.account_ref, source))
            if link.external_deleted_at:
                freshness = "source_deleted"
            elif state is None or state.last_success_at is None:
                unhealthy = state is not None and state.status in ("blocked", "error", "waiting")
                freshness = "unavailable" if unhealthy else "unknown"
            elif state.status in ("blocked", "error", "waiting"):
                freshness = "unavailable"
            elif datetime.now(UTC) - _utc(state.last_success_at) > STALE_AFTER:
                freshness = "stale"
            else:
                freshness = "fresh"
        title = task.title if link is None else meta_title
        return SearchItem(
            task_uid=task.id,
            source=source,
            source_label=_LABELS[source],
            object_kind=link.object_kind if link else None,
            title=redact_text(title) if title else None,
            snippet=redact_text(task.description)[:160] if task.description else None,
            status=task.status,
            priority=task.priority,
            due_on=task.due_on,
            updated_at=task.updated_at,
            freshness=freshness,
        )
