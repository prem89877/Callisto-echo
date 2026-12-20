"""Validated UMCS request and response contracts."""

from __future__ import annotations

import json
import math
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

# UMCS ``memory_records.kind`` vocabulary. "EVIDENCE" (Prompt 3) holds externally sourced
# material (WEB/EMAIL) so it is never stored as a user FACT/PREFERENCE.
MemoryType = Literal["FACT", "PREFERENCE", "EPISODIC", "PROCEDURAL", "ENTITY", "EVIDENCE"]
# AISL/extraction MemoryKind -> UMCS memory_type. Single source of truth for schemas, API and
# the extraction pipeline (see PROMPT3_ADAPTER_CONTRACT.md).
EXTRACTION_KIND_TO_MEMORY_TYPE: dict[str, MemoryType] = {
    "USER_FACT": "FACT",
    "USER_PREFERENCE": "PREFERENCE",
    "TASK_HISTORY": "EPISODIC",
    "EXTERNAL_EVIDENCE": "EVIDENCE",
}
MemoryStatus = Literal["ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED", "DELETED", "EXPIRED"]
ContextType = Literal["message", "summary", "turn_state", "tool_observation", "working_note"]
# Finalized provenance vocabulary (migration 0020): where content came from. Never a trust level.
OriginType = Literal["USER", "WEB", "EMAIL", "SYSTEM"]
# Reliability of the source; only AISL provenance verification may produce VERIFIED.
SourceTrust = Literal["VERIFIED", "UNVERIFIED", "BLOCKED"]
ConflictDecision = Literal[
    "keep_existing", "accept_conflicting", "retain_both", "needs_clarification"
]

MAX_METADATA_DEPTH = 4
MAX_METADATA_BYTES = 8192
_OPAQUE_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def _validate_tz_future(value: datetime, *, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware.")
    if value <= datetime.now(UTC):
        raise ValueError(f"{field_name} must be in the future.")
    return value


def _validate_opaque_ref(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped or not _OPAQUE_REF_PATTERN.fullmatch(stripped):
        raise ValueError(
            f"{field_name} must be 1 to 128 safe opaque reference characters ([A-Za-z0-9._:-])."
        )
    return stripped


def _json_depth(node: Any, depth: int = 1) -> int:
    if isinstance(node, dict):
        if not node:
            return depth
        return max(_json_depth(v, depth + 1) for v in node.values())
    if isinstance(node, list):
        if not node:
            return depth
        return max(_json_depth(v, depth + 1) for v in node)
    return depth


def _validate_metadata(value: dict[str, Any]) -> dict[str, Any]:
    if _json_depth(value) > MAX_METADATA_DEPTH:
        raise ValueError(f"Metadata nesting depth cannot exceed {MAX_METADATA_DEPTH}.")
    try:
        serialized = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("Metadata must be valid JSON without NaN or Infinity.") from exc
    if len(serialized) > MAX_METADATA_BYTES:
        raise ValueError(f"Metadata serialized size cannot exceed {MAX_METADATA_BYTES} bytes.")
    return value


class MemoryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    memory_type: MemoryType
    content: str = Field(min_length=1, max_length=20000)
    metadata: dict[str, Any] = Field(default_factory=dict, max_length=50)
    source_ref: str | None = Field(default=None, max_length=256)
    category: str | None = Field(default=None, min_length=1, max_length=80)
    origin_type: OriginType = "USER"
    importance: float | None = Field(default=None, ge=0, le=1)
    retention_until: datetime | None = None
    retention_class: Literal["LONG_TERM", "TEMPORARY"] = "LONG_TERM"
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    task_ref: str | None = Field(default=None, min_length=1, max_length=128)
    run_ref: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("content")
    @classmethod
    def non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Memory content cannot be blank.")
        return value.strip()

    @field_validator("category")
    @classmethod
    def valid_category(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("Memory category cannot be blank.")
        return stripped

    @field_validator("importance")
    @classmethod
    def finite_importance(cls, value: float | None) -> float | None:
        if value is not None and not math.isfinite(value):
            raise ValueError("Importance must be a finite number.")
        return value

    @field_validator("metadata")
    @classmethod
    def valid_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_metadata(value)

    @field_validator("retention_until")
    @classmethod
    def valid_retention_until(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _validate_tz_future(value, field_name="retention_until")

    @field_validator("source_ref")
    @classmethod
    def valid_source_ref(cls, value: str | None) -> str | None:
        return _validate_opaque_ref(value, field_name="source_ref")

    @field_validator("idempotency_key")
    @classmethod
    def valid_idempotency_key(cls, value: str | None) -> str | None:
        return _validate_opaque_ref(value, field_name="idempotency_key")

    @field_validator("task_ref")
    @classmethod
    def valid_task_ref(cls, value: str | None) -> str | None:
        return _validate_opaque_ref(value, field_name="task_ref")

    @field_validator("run_ref")
    @classmethod
    def valid_run_ref(cls, value: str | None) -> str | None:
        return _validate_opaque_ref(value, field_name="run_ref")


class MemoryUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: str = Field(min_length=1, max_length=20000)
    expected_version: int = Field(ge=1)
    source_ref: str | None = Field(default=None, max_length=256)
    change_reason: str | None = Field(default=None, max_length=300)

    @field_validator("content")
    @classmethod
    def non_blank_update(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Memory content cannot be blank.")
        return value.strip()


class MemoryRollback(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_version: int = Field(ge=1)
    expected_version: int = Field(ge=1)
    reason: str = Field(min_length=1, max_length=300)

    @field_validator("reason")
    @classmethod
    def non_blank_reason(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Rollback reason cannot be blank.")
        return value.strip()


class MemoryRestore(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    reason: str | None = Field(default=None, max_length=300)

    @field_validator("reason")
    @classmethod
    def valid_restore_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("Restore reason cannot be blank.")
        return stripped


class MemoryRead(BaseModel):
    """Canonical public memory representation matching the HTTP response contract."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)
    memory_id: uuid.UUID
    memory_type: str = Field(validation_alias=AliasChoices("kind", "memory_type"))
    category: str | None = None
    content: str
    content_sha256: str | None = None
    # Public synonym of content_sha256 (the ORM exposes content_hash as a synonym; no 2nd column).
    content_hash: str | None = None
    version_number: int = 1
    status: str
    origin_type: str = "USER"
    sensitivity: str | None = None
    # trust_status: AISL assessment of the current content version.
    trust_status: str = "UNVERIFIED"
    # source_trust: reliability of the source/origin; independent of origin_type.
    source_trust: str = "UNVERIFIED"
    is_instruction_like: bool = False
    assessed_version: int | None = None
    provenance: dict[str, Any] | None = None
    taint: dict[str, Any] | None = None
    idempotency_key: str | None = None
    vault_record_id: uuid.UUID | None = None
    task_ref: str | None = None
    run_ref: str | None = None
    source_ref: str | None = None
    retention_until: datetime | None = None
    retention_class: Literal["LONG_TERM", "TEMPORARY"] = "LONG_TERM"
    embedding_ref: uuid.UUID | None = None
    embedding_model: str | None = None
    embedding_version: str | None = None
    embedding_dimension: int | None = None
    embedded_at: datetime | None = None
    embedding_status: str = "PENDING"
    importance: float | None = None
    conflict_status: str = "NONE"
    metadata: dict[str, Any] = Field(
        default_factory=dict, validation_alias=AliasChoices("metadata_json", "metadata")
    )
    created_at: datetime
    updated_at: datetime


class ContextCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    conversation_ref: str = Field(min_length=1, max_length=256)
    context_type: ContextType
    content: str = Field(min_length=1, max_length=20000)
    metadata: dict[str, Any] = Field(default_factory=dict, max_length=50)
    expires_at: datetime
    task_ref: str | None = Field(default=None, min_length=1, max_length=128)
    run_ref: str | None = Field(default=None, min_length=1, max_length=128)
    source_ref: str | None = Field(default=None, max_length=256)

    @field_validator("conversation_ref")
    @classmethod
    def conversation_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Conversation reference cannot be blank.")
        return value.strip()

    @field_validator("content")
    @classmethod
    def context_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Context content cannot be blank.")
        return value.strip()

    @field_validator("metadata")
    @classmethod
    def valid_context_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_metadata(value)

    @field_validator("expires_at")
    @classmethod
    def valid_expires_at(cls, value: datetime) -> datetime:
        return _validate_tz_future(value, field_name="expires_at")

    @field_validator("task_ref")
    @classmethod
    def valid_context_task_ref(cls, value: str | None) -> str | None:
        return _validate_opaque_ref(value, field_name="task_ref")

    @field_validator("run_ref")
    @classmethod
    def valid_context_run_ref(cls, value: str | None) -> str | None:
        return _validate_opaque_ref(value, field_name="run_ref")

    @field_validator("source_ref")
    @classmethod
    def valid_context_source_ref(cls, value: str | None) -> str | None:
        return _validate_opaque_ref(value, field_name="source_ref")


class ConflictCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    conflicting_content: str = Field(min_length=1, max_length=20000)
    source_ref: str | None = Field(default=None, max_length=256)
    origin_type: OriginType = "USER"
    information_freshness: str | None = Field(default=None, max_length=80)
    requires_user_clarification: bool = True

    @field_validator("conflicting_content")
    @classmethod
    def conflict_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Conflicting content cannot be blank.")
        return value.strip()


class ConflictResolution(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resolution: str = Field(min_length=1, max_length=500)
    decision: ConflictDecision = "needs_clarification"

    @field_validator("resolution")
    @classmethod
    def resolution_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Resolution text cannot be blank.")
        return value.strip()


class ConflictDismiss(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resolution: str = Field(min_length=1, max_length=500)

    @field_validator("resolution")
    @classmethod
    def dismiss_resolution_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Resolution text cannot be blank.")
        return value.strip()


class EmbeddingCreate(BaseModel):
    """Internal-only schema used by lifecycle.store_embedding; never exposed over HTTP."""

    model_config = ConfigDict(extra="forbid")
    embedding_model: str = Field(min_length=1, max_length=160)
    embedding_version: str = Field(min_length=1, max_length=80)
    dimensions: int = Field(ge=1536, le=1536)
    source_version_number: int = Field(ge=1)
    embedding: list[float] = Field(min_length=1536, max_length=1536)

    @field_validator("embedding")
    @classmethod
    def finite_embedding(cls, value: list[float]) -> list[float]:
        if any(
            isinstance(item, bool)
            or not isinstance(item, (int, float))
            or not math.isfinite(float(item))
            or abs(float(item)) >= 1e38
            for item in value
        ):
            raise ValueError("Embedding values must be finite numbers.")
        return value


class RetrievalFiltersSchema(BaseModel):
    """Optional metadata filters for retrieval."""

    model_config = ConfigDict(extra="forbid")
    category: str | None = Field(default=None, max_length=80)
    origin_type: OriginType | None = None
    memory_type: MemoryType | None = None
    retention_class: Literal["LONG_TERM", "TEMPORARY"] | None = None
    sensitivity_allow: list[str] | None = Field(default=None, max_length=10)


class SemanticSearchRequest(BaseModel):
    """Public semantic search request; never accepts raw vectors or model-routing fields."""

    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=2000)
    limit: int = Field(default=10, ge=1, le=50)
    mode: Literal["semantic", "exact", "filtered"] = "semantic"
    # ``None`` means "use the server default" (UMCS_RETRIEVAL_* settings).
    min_similarity: float | None = Field(default=None, ge=0.0, le=1.0)
    filters: RetrievalFiltersSchema | None = None
    fallback_enabled: bool = True
    timeout_seconds: float | None = Field(default=None, gt=0, le=30.0)
    ef_search: int | None = Field(default=None, ge=10, le=400)
    iterative_scan: bool | None = None
    max_ef_search: int | None = Field(default=None, ge=40, le=1000)

    @field_validator("query")
    @classmethod
    def non_blank_query(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Search query cannot be blank.")
        return value.strip()


class RetrievalResultResponse(BaseModel):
    """Public retrieval result response."""

    items: list[dict[str, Any]]
    mode: str
    threshold_applied: float
    fallback_used: bool
    elapsed_ms: float
    ef_search_used: int
    dedup_removed: int
    scanned_candidates: int


# ---------------------------------------------------------------------------
# Prompt 8 — Context Assembly request / response
# ---------------------------------------------------------------------------
class ContextAssemblyRequest(BaseModel):
    """Public request body for POST /umcs/context/assemble.

    `user_command` and `conversation_ref` are required. All other inputs are
    optional opaque payloads; TOME/WORE data is passed through unchanged and
    never interpreted by UMCS.
    """

    model_config = ConfigDict(extra="forbid")

    user_command: str = Field(min_length=1, max_length=8_000)
    conversation_ref: str = Field(min_length=1, max_length=256)
    system_instructions: list[str] = Field(default_factory=list, max_length=50)
    temporary_instructions: list[str] = Field(default_factory=list, max_length=50)
    tome_task_info: dict[str, Any] | None = None
    wore_execution_state: dict[str, Any] | None = None
    security_decisions: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    model_id: str | None = Field(default=None, min_length=1, max_length=120)
    budget_tokens: int | None = Field(default=None, ge=1_000, le=2_000_000)
    reserved_system_tokens: int | None = Field(default=None, ge=0, le=200_000)
    reserved_user_tokens: int | None = Field(default=None, ge=0, le=200_000)
    limit: int = Field(default=50, ge=1, le=100)

    @field_validator("user_command")
    @classmethod
    def non_blank_user_command(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("user_command cannot be blank.")
        return value.strip()

    @field_validator("conversation_ref")
    @classmethod
    def non_blank_conversation_ref(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("conversation_ref cannot be blank.")
        return value.strip()

    @field_validator("system_instructions", "temporary_instructions")
    @classmethod
    def non_blank_instruction_items(cls, value: list[str]) -> list[str]:
        cleaned = [s.strip() for s in value if isinstance(s, str) and s.strip()]
        return cleaned


class ContextAssemblyMetricsResponse(BaseModel):
    """Non-sensitive metrics about a context assembly run."""

    model_config = ConfigDict(extra="forbid")

    model_id: str
    model_verified: bool
    budget_total: int
    budget_available: int
    user_command_tokens: int
    system_instructions_tokens: int
    temporary_instructions_tokens: int
    task_dependencies_tokens: int
    execution_state_tokens: int
    long_term_tokens: int
    short_term_tokens: int
    security_decisions_tokens: int
    total_used_tokens: int
    dropped_items_count: int
    overflow: bool
    truncated_sections: list[str]


class ContextAssemblyResponse(BaseModel):
    """Public response for POST /umcs/context/assemble."""

    model_config = ConfigDict(extra="forbid")

    user_command: str
    system_instructions: list[str]
    temporary_instructions: list[str]
    task_dependencies: dict[str, Any] | None
    execution_state: dict[str, Any] | None
    long_term_memories: list[dict[str, Any]]
    short_term_context: list[dict[str, Any]]
    security_decisions: list[dict[str, Any]]
    metrics: ContextAssemblyMetricsResponse
    overflow: bool
    truncated_sections: list[str]
    model_id: str
    model_verified: bool


class MemoryExtractRequest(BaseModel):
    """Free text to extract memories from. Identity, provenance and trust are server-side."""

    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=20000)

    @field_validator("text")
    @classmethod
    def non_blank_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Text cannot be blank.")
        return value  # unchanged: the gate must see exactly what the user sent
