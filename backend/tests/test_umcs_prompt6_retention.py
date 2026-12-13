"""Prompt 6 deterministic retention and deletion lifecycle tests."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db import models  # noqa: F401
from app.db.base import Base
from app.security.data_protection import Classification
from app.umcs.context_assembly import ContextAssemblyInput
from app.umcs.lifecycle import (
    assemble_context,
    assemble_full_context,
    delete_memory,
    mark_temporary_memory_completed,
    register_vault_pointer,
    run_retention_sweep,
    store_context,
)
from app.umcs.model_context_config import get_model_config
from app.umcs.models import (
    ConversationContext,
    MemoryAuditReference,
    MemoryEmbedding,
    MemoryVersion,
    SensitiveVaultAudit,
    SensitiveVaultRecord,
)
from app.umcs.repository import create_memory
from app.umcs.retention_policy import (
    TEMPORARY_RETENTION_DAYS,
    task_context_is_protected,
    temporary_expiry,
    temporary_record_is_expired,
)
from app.umcs.schemas import ContextCreate, MemoryCreate
from app.umcs.sensitive_vault import VaultObjectRef


@pytest_asyncio.fixture
async def db():
    pytest.importorskip("aiosqlite")
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


def _utc(value: datetime) -> datetime:
    """SQLite drops tzinfo on reload; all stored values are UTC."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def test_temporary_retention_is_exactly_30_days_from_completion_or_last_use() -> None:
    completed = datetime(2026, 1, 1, tzinfo=UTC)
    last_use = datetime(2026, 2, 1, tzinfo=UTC)
    assert TEMPORARY_RETENTION_DAYS == 30
    assert temporary_expiry(completed_at=completed) == completed + timedelta(days=30)
    assert temporary_expiry(last_relevant_use_at=last_use) == last_use + timedelta(days=30)


def test_long_term_preference_is_not_expired_by_30_day_policy() -> None:
    now = datetime(2026, 3, 1, tzinfo=UTC)
    assert not temporary_record_is_expired(
        retention_class="LONG_TERM", retention_until=now - timedelta(days=900), now=now
    )
    assert not temporary_record_is_expired(
        retention_class="TEMPORARY", retention_until=None, now=now
    )


def test_temporary_deadline_is_inclusive_and_controlled() -> None:
    now = datetime(2026, 3, 1, tzinfo=UTC)
    deadline = now + timedelta(days=30)
    assert not temporary_record_is_expired(
        retention_class="TEMPORARY", retention_until=deadline, now=now
    )
    assert temporary_record_is_expired(
        retention_class="TEMPORARY", retention_until=deadline, now=deadline
    )


@pytest.mark.parametrize("state", ["ACTIVE", "RUNNING", "PAUSED", "RESUMABLE", "PENDING"])
def test_active_and_paused_task_context_is_protected(state: str) -> None:
    assert task_context_is_protected(state, "COMPLETED")


def test_unknown_task_state_fails_closed_and_only_all_terminal_states_release() -> None:
    assert task_context_is_protected(None, None)
    assert task_context_is_protected("UNKNOWN", "COMPLETED")
    assert task_context_is_protected("COMPLETED", None, task_ref="task-1", run_ref="run-1")
    assert not task_context_is_protected(
        "COMPLETED", "CANCELLED", task_ref="task-1", run_ref="run-1"
    )


def test_controlled_timestamps_must_be_timezone_aware() -> None:
    with pytest.raises(ValueError):
        temporary_expiry(last_relevant_use_at=datetime(2026, 1, 1))
    with pytest.raises(ValueError):
        temporary_record_is_expired(
            retention_class="TEMPORARY",
            retention_until=datetime(2026, 1, 1),
            now=datetime(2026, 2, 1, tzinfo=UTC),
        )


@pytest.mark.asyncio
async def test_temporary_memory_completion_reanchors_30_day_deadline(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        record = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC",
                content="temporary task note",
                retention_class="TEMPORARY",
                retention_until=datetime.now(UTC) + timedelta(days=90),
            ),
        )
        assert _utc(record.retention_until) <= datetime.now(UTC) + timedelta(days=30, seconds=2)
        completed = datetime(2026, 1, 5, tzinfo=UTC)
        updated = await mark_temporary_memory_completed(
            session,
            owner_user_id=owner,
            memory_id=record.memory_id,
            completed_at=completed,
        )
        assert _utc(updated.retention_until) == completed + timedelta(days=30)


@pytest.mark.asyncio
async def test_long_term_preference_survives_expiry_sweep_and_temporary_expires(db) -> None:
    owner = uuid.uuid4()
    now = datetime(2026, 4, 1, tzinfo=UTC)
    async with db() as session:
        permanent = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="PREFERENCE", content="prefers concise answers"),
        )
        permanent.retention_until = now - timedelta(
            days=900
        )  # legacy value must not expire LONG_TERM
        temporary = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC", content="temporary result", retention_class="TEMPORARY"
            ),
        )
        temporary.retention_until = now - timedelta(seconds=1)
        await session.commit()
        result = await run_retention_sweep(session, owner_user_id=owner, now=now)
        assert result["memories_expired"] == 1
        assert permanent.status == "ACTIVE"
        assert temporary.status == "EXPIRED"
        assembled = await assemble_context(session, owner_user_id=owner, conversation_ref="none")
        assert any(item["content"] == "prefers concise answers" for item in assembled["long_term"])


@pytest.mark.asyncio
async def test_active_paused_context_and_memory_are_protected_by_tome_wore(db) -> None:
    owner = uuid.uuid4()
    now = datetime.now(UTC)
    async with db() as session:
        context = await store_context(
            session,
            owner_user_id=owner,
            payload=ContextCreate(
                conversation_ref="c-active",
                context_type="working_note",
                content="resume this task",
                task_ref="task-1",
                expires_at=now + timedelta(days=1),
            ),
        )
        context.created_at = now - timedelta(days=2)
        context.expires_at = now - timedelta(seconds=1)
        memory = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC",
                content="task checkpoint",
                retention_class="TEMPORARY",
                task_ref="task-1",
            ),
        )
        memory.retention_until = now - timedelta(seconds=1)
        await session.commit()

        async def resolver(task_ref, run_ref):
            return "PAUSED", None

        result = await run_retention_sweep(
            session, owner_user_id=owner, now=now, task_status_resolver=resolver
        )
        assert result["memories_expired"] == 0
        assert result["contexts_expired"] == 0
        assembled = await assemble_context(
            session, owner_user_id=owner, conversation_ref="c-active", task_status_resolver=resolver
        )
        assert any(item["content"] == "resume this task" for item in assembled["short_term"])
        assert any(item["content"] == "task checkpoint" for item in assembled["long_term"])


@pytest.mark.asyncio
async def test_missing_or_failed_lifecycle_resolver_fails_closed(db) -> None:
    owner = uuid.uuid4()
    now = datetime.now(UTC)
    async with db() as session:
        row = await store_context(
            session,
            owner_user_id=owner,
            payload=ContextCreate(
                conversation_ref="c-fail",
                context_type="working_note",
                content="keep safely",
                run_ref="run-1",
                expires_at=now + timedelta(days=1),
            ),
        )
        row.created_at = now - timedelta(days=2)
        row.expires_at = now - timedelta(seconds=1)
        await session.commit()
        result = await run_retention_sweep(session, owner_user_id=owner, now=now)
        assert result["contexts_expired"] == 0
        assembled = await assemble_context(session, owner_user_id=owner, conversation_ref="c-fail")
        assert assembled["short_term"][0]["content"] == "keep safely"


@pytest.mark.asyncio
async def test_short_term_retrieval_is_conversation_scoped_and_refreshes_inactivity(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        a = await store_context(
            session,
            owner_user_id=owner,
            payload=ContextCreate(
                conversation_ref="only-a",
                context_type="message",
                content="recent context",
                source_ref="source:turn-12",
                expires_at=datetime.now(UTC) + timedelta(days=1),
            ),
        )
        await store_context(
            session,
            owner_user_id=owner,
            payload=ContextCreate(
                conversation_ref="other",
                context_type="message",
                content="must not load",
                expires_at=datetime.now(UTC) + timedelta(days=1),
            ),
        )
        assembled = await assemble_context(session, owner_user_id=owner, conversation_ref="only-a")
        assert [x["content"] for x in assembled["short_term"]] == ["recent context"]
        assert assembled["short_term"][0]["source_ref"] == "source:turn-12"
        refreshed = await session.get(ConversationContext, a.id)
        assert refreshed.last_relevant_use_at is not None
        assert _utc(refreshed.expires_at) > datetime.now(UTC) + timedelta(days=29)


@pytest.mark.asyncio
async def test_embedding_and_version_payloads_are_deleted_and_repeated_delete_is_idempotent(
    db,
) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        row = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type="FACT", content="delete me"),
        )
        _c_row_memory_id = row.memory_id
        session.add(
            MemoryEmbedding(
                memory_id=_c_row_memory_id,
                user_id=owner,
                tenant_id=str(owner),
                embedding_model="test",
                embedding_version="v1",
                dimensions=1536,
                embedding_dimension=1536,
                source_version_number=1,
                status="READY",
                content_sha256=row.content_sha256,
                embedding=[0.0] * 1536,
            )
        )
        await session.commit()
        await delete_memory(session, owner_user_id=owner, memory_id=_c_row_memory_id)
        await delete_memory(session, owner_user_id=owner, memory_id=_c_row_memory_id)
        assert await session.scalar(select(func.count()).select_from(MemoryEmbedding)) == 0
        assert await session.scalar(select(func.count()).select_from(MemoryVersion)) == 0
        audits = await session.scalar(
            select(func.count())
            .select_from(MemoryAuditReference)
            .where(
                MemoryAuditReference.memory_id == _c_row_memory_id,
                MemoryAuditReference.action == "DELETE",
            )
        )
        assert audits == 1


@pytest.mark.asyncio
async def test_terminal_task_context_expires_and_audit_retention_is_not_swept(db) -> None:
    owner = uuid.uuid4()
    now = datetime.now(UTC)
    async with db() as session:
        row = await store_context(
            session,
            owner_user_id=owner,
            payload=ContextCreate(
                conversation_ref="terminal",
                context_type="working_note",
                content="terminal context",
                task_ref="task-terminal",
                expires_at=now + timedelta(days=1),
            ),
        )
        row.created_at = now - timedelta(days=2)
        row.expires_at = now - timedelta(seconds=1)
        await session.commit()

        async def resolver(task_ref, run_ref):
            return "COMPLETED", "CANCELLED"

        result = await run_retention_sweep(
            session, owner_user_id=owner, now=now, task_status_resolver=resolver
        )
        assert result["contexts_expired"] == 1
        # Audit rows are separate from memory/context retention and are not swept here.
        assert await session.scalar(select(func.count()).select_from(MemoryAuditReference)) >= 1


@pytest.mark.asyncio
async def test_sensitive_vault_retention_is_separate_and_failed_deletion_recovers(db) -> None:
    owner = uuid.uuid4()
    now = datetime.now(UTC)

    class Adapter:
        def __init__(self, fail: bool) -> None:
            self.fail = fail
            self.deleted: list[str] = []

        async def delete(self, *, owner_user_id: str, object_id: str) -> None:
            if self.fail:
                raise RuntimeError("temporary vault outage")
            self.deleted.append(object_id)

    async with db() as session:
        vault = await register_vault_pointer(
            session,
            owner_user_id=owner,
            object_ref=VaultObjectRef(
                object_id="vault://prompt6-object",
                owner_user_id=str(owner),
                classification=Classification.CONFIDENTIAL,
                key_reference="kms://key-1",
            ),
            retention_until=now + timedelta(days=5),
        )
        _c_vault_id = vault.id
        temporary = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC", content="short-lived", retention_class="TEMPORARY"
            ),
        )
        temporary.retention_until = now - timedelta(seconds=1)
        await session.commit()
        first = await run_retention_sweep(session, owner_user_id=owner, now=now)
        assert first["memories_expired"] == 1
        still_active = await session.get(SensitiveVaultRecord, _c_vault_id)
        assert still_active.deletion_status == "ACTIVE"

        still_active.retention_until = now - timedelta(seconds=1)
        await session.commit()
        failed = await run_retention_sweep(
            session, owner_user_id=owner, now=now, vault_adapter=Adapter(fail=True)
        )
        assert failed["vault_records_pending_delete"] == 1
        pending = await session.get(SensitiveVaultRecord, _c_vault_id)
        assert pending.deletion_status == "PENDING_DELETE"

        adapter = Adapter(fail=False)
        recovered = await run_retention_sweep(
            session, owner_user_id=owner, now=now, vault_adapter=adapter
        )
        deleted = await session.get(SensitiveVaultRecord, _c_vault_id)
        assert recovered["vault_records_deleted"] == 1
        assert adapter.deleted == ["vault://prompt6-object"]
        assert deleted.deletion_status == "DELETED"
        assert (
            await session.scalar(
                select(func.count())
                .select_from(SensitiveVaultAudit)
                .where(SensitiveVaultAudit.vault_record_id == _c_vault_id)
            )
            >= 2
        )


@pytest.mark.asyncio
async def test_unused_temporary_memory_expires_30_days_after_last_use(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        record = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC", content="never reused", retention_class="TEMPORARY"
            ),
        )
        anchor = _utc(record.retention_until) - timedelta(days=30)
        before = await run_retention_sweep(
            session, owner_user_id=owner, now=anchor + timedelta(days=29)
        )
        assert before["memories_expired"] == 0
        assert record.status == "ACTIVE"
        after = await run_retention_sweep(
            session, owner_user_id=owner, now=anchor + timedelta(days=31)
        )
        assert after["memories_expired"] == 1
        assert record.status == "EXPIRED"
        repeat = await run_retention_sweep(
            session, owner_user_id=owner, now=anchor + timedelta(days=32)
        )
        assert repeat["memories_expired"] == 0


@pytest.mark.asyncio
async def test_completed_temporary_memory_expires_30_days_after_completion(db) -> None:
    owner = uuid.uuid4()
    completed = datetime(2026, 1, 5, tzinfo=UTC)
    async with db() as session:
        record = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC", content="finished work", retention_class="TEMPORARY"
            ),
        )
        await mark_temporary_memory_completed(
            session, owner_user_id=owner, memory_id=record.memory_id, completed_at=completed
        )
        early = await run_retention_sweep(
            session, owner_user_id=owner, now=completed + timedelta(days=29, hours=23)
        )
        assert early["memories_expired"] == 0
        due = await run_retention_sweep(
            session, owner_user_id=owner, now=completed + timedelta(days=30)
        )
        assert due["memories_expired"] == 1
        assert record.status == "EXPIRED"


# ---------------------------------------------------------------------------
# Prompt 8 — context assembly behaviour assertions
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_assemble_full_context_preserves_user_command_and_system_instructions(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="Summarize the plan",
                conversation_ref="conv-p8",
                system_instructions=["Be concise.", "No markdown."],
                budget_tokens=32_000,
            ),
        )
        assert output.user_command == "Summarize the plan"
        assert output.system_instructions == ["Be concise.", "No markdown."]
        assert output.overflow is False
        assert output.truncated_sections == []


@pytest.mark.asyncio
async def test_assemble_full_context_passes_tome_wore_opaquely(db) -> None:
    owner = uuid.uuid4()
    task_info = {"task_id": "t-1", "status": "RUNNING", "notes": "keep me"}
    exec_state = {"run_id": "r-1", "checkpoint": {"step": 3}}
    async with db() as session:
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="continue",
                conversation_ref="conv-p8-tw",
                tome_task_info=task_info,
                wore_execution_state=exec_state,
                budget_tokens=32_000,
            ),
        )
        assert output.task_dependencies == task_info
        assert output.execution_state == exec_state


@pytest.mark.asyncio
async def test_assemble_full_context_reports_overflow_when_budget_is_tiny(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="x",
                conversation_ref="conv-p8-overflow",
                system_instructions=["very long system instruction " * 500],
                budget_tokens=1_000,
                reserved_system_tokens=100,
                reserved_user_tokens=100,
            ),
        )
        assert output.overflow is True
        assert "system_instructions" in output.truncated_sections


def test_historical_gemini_models_are_unverified() -> None:
    for model_id in ("gemini-3.8-flash", "gemini-3.6-flash", "gemini-3-flash", "gemini-2.5-flash"):
        cfg = get_model_config(model_id)
        assert cfg.verification == "UNVERIFIED"
        assert "UNVERIFIED" in cfg.notes or "Verify" in cfg.notes


@pytest.mark.asyncio
async def test_temporary_memory_keeps_shorter_caller_deadline(db) -> None:
    owner = uuid.uuid4()
    now = datetime.now(UTC)
    deadline = now + timedelta(days=5)
    async with db() as session:
        record = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC",
                content="short deadline note",
                retention_class="TEMPORARY",
                retention_until=deadline,
            ),
        )
        assert _utc(record.retention_until) == deadline

        # Reuse during context assembly must not push the deadline out.
        await assemble_context(session, owner_user_id=owner, conversation_ref="none")
        await session.refresh(record)
        assert _utc(record.retention_until) == deadline

        # Neither may completion.
        updated = await mark_temporary_memory_completed(
            session, owner_user_id=owner, memory_id=record.memory_id, completed_at=now
        )
        assert _utc(updated.retention_until) == deadline

        result = await run_retention_sweep(
            session, owner_user_id=owner, now=deadline + timedelta(seconds=1)
        )
        assert result["memories_expired"] == 1


@pytest.mark.asyncio
async def test_caller_cannot_set_server_owned_retention_key(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        record = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(
                memory_type="EPISODIC",
                content="forged deadline",
                retention_class="TEMPORARY",
                metadata={"umcs_retention_deadline": "2000-01-01T00:00:00+00:00", "a": 1},
            ),
        )
        assert record.metadata_json == {"a": 1}
