"""Request/response schemas. External IDs and hashes are never part of display payloads."""

import uuid
from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Status = Literal["pending", "in_progress", "completed", "cancelled"]
Priority = Literal["low", "normal", "high", "urgent"]
Kind = Literal["internal", "google_linked"]
ObjectKind = Literal["gmail_message", "gmail_thread", "drive_file", "calendar_event"]
SortKey = Literal["created_at", "updated_at", "due_on", "priority", "title"]


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Organization(_Input):
    priority: Priority = "normal"
    status: Status = "pending"
    category_id: uuid.UUID | None = None
    tag_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)


class TaskCreate(Organization):
    title: str = Field(min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=4000)
    due_on: date | None = None  # informational only; scheduling stays in Google Calendar/SREM
    domain_ref_type: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,49}$")
    domain_ref_id: str | None = Field(default=None, min_length=1, max_length=200)


class LinkedTaskCreate(Organization):
    account_ref: str = Field(min_length=1, max_length=128)
    object_kind: ObjectKind
    external_id: str = Field(min_length=1, max_length=512)
    content_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class TaskUpdate(_Input):
    expected_version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=4000)
    due_on: date | None = None
    status: Status | None = None
    priority: Priority | None = None
    category_id: uuid.UUID | None = None
    tag_ids: list[uuid.UUID] | None = Field(default=None, max_length=20)


class VersionIn(_Input):
    expected_version: int = Field(ge=1)


class TaskFilter(_Input):
    status: list[Status] | None = None
    priority: list[Priority] | None = None
    category_id: uuid.UUID | None = None
    tag_id: uuid.UUID | None = None
    kind: Kind | None = None
    due_from: date | None = None
    due_to: date | None = None
    state: Literal["active", "archived", "deleted"] = "active"
    sort: SortKey = "created_at"
    order: Literal["asc", "desc"] = "desc"


class TaskListQuery(TaskFilter):
    saved_filter_id: uuid.UUID | None = None  # replaces the other filter parameters
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=100_000)


class TaskOut(BaseModel):
    task_uid: uuid.UUID
    kind: Kind
    source_label: str
    title: str | None
    description: str | None
    status: str
    priority: str
    category_id: uuid.UUID | None
    tag_ids: list[uuid.UUID]
    due_on: date | None
    version: int
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None
    archived_at: datetime | None
    deleted_at: datetime | None
    source_deleted: bool


class TaskPage(BaseModel):
    items: list[TaskOut]
    total: int
    limit: int
    offset: int


class NameIn(_Input):
    name: str = Field(min_length=1, max_length=80)


class NamedOut(BaseModel):
    id: uuid.UUID
    name: str


class SavedFilterIn(_Input):
    name: str = Field(min_length=1, max_length=80)
    criteria: TaskFilter


class SavedFilterOut(BaseModel):
    id: uuid.UUID
    name: str
    criteria: TaskFilter


class SyncStatusOut(BaseModel):
    """No account references, cursors or channel identifiers."""

    source_label: str
    state: Literal["ok", "never_synced", "syncing", "unavailable", "reconnect_required"]
    last_success_at: datetime | None


class ConflictOut(BaseModel):
    id: uuid.UUID
    task_uid: uuid.UUID
    kind: str
    status: str
    created_at: datetime


class ConflictResolveIn(_Input):
    status: Literal["acknowledged", "dismissed"]


class HistoryOut(BaseModel):
    sequence: int
    event_type: str
    action: str
    changed: dict[str, Any]
    source: str
    occurred_at: datetime
