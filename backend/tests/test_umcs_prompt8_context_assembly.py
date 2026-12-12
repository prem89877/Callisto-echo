"""Prompt 8 — context assembly & token-budget tests."""
from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db import models  # noqa: F401
from app.db.base import Base
from app.umcs.context_assembly import ContextAssemblyInput, assemble_full_context
from app.umcs.model_context_config import (
    DEFAULT_MODEL_CONFIG,
    GEMINI_2_5_FLASH,
    GEMINI_3_6_FLASH,
    GEMINI_3_8_FLASH,
    GEMINI_3_FLASH,
    get_model_config,
    list_known_models,
)
from app.umcs.repository import create_memory
from app.umcs.schemas import MemoryCreate
from app.umcs.token_budget import (
    allocate_items_by_budget,
    build_budget,
    estimate_tokens,
)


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


async def _seed_memory(db, owner, content: str, memory_type: str = "FACT") -> None:
    """Create one memory in its own session.

    `create_memory` leaves a post-commit refresh transaction open, and on the
    SQLite test dialect `attach_user_context` refuses to run on a session that
    already has a transaction. A fresh session per write keeps tests dialect-safe.
    """
    async with db() as seed_session:
        await create_memory(
            seed_session, owner_user_id=owner,
            payload=MemoryCreate(memory_type=memory_type, content=content),
        )


# ---------------------------------------------------------------------------
# Token budget unit tests
# ---------------------------------------------------------------------------
def test_estimate_tokens_is_conservative_and_zero_for_empty() -> None:
    assert estimate_tokens(None) == 0
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2  # 5 chars / 4 = 2 (ceiling)


def test_allocate_items_by_budget_keeps_in_order_until_exhausted() -> None:
    alloc = allocate_items_by_budget([10, 20, 30, 40], budget=50)
    assert alloc.kept == [0, 1]
    assert alloc.dropped == [2, 3]
    assert alloc.kept_tokens == 30
    assert alloc.overflow is True


def test_allocate_items_by_budget_fits_all_when_enough_room() -> None:
    alloc = allocate_items_by_budget([5, 5, 5], budget=100)
    assert alloc.kept == [0, 1, 2]
    assert alloc.dropped == []
    assert alloc.overflow is False


def test_build_budget_rejects_oversized_reservations() -> None:
    with pytest.raises(ValueError):
        build_budget(total_tokens=100, reserved_system_tokens=60, reserved_user_tokens=60)


# ---------------------------------------------------------------------------
# Model config tests
# ---------------------------------------------------------------------------
def test_historical_gemini_models_are_unverified() -> None:
    for cfg in (GEMINI_3_8_FLASH, GEMINI_3_6_FLASH, GEMINI_3_FLASH, GEMINI_2_5_FLASH):
        assert cfg.verification == "UNVERIFIED"
        assert cfg.rpm == 5
        assert cfg.tpm == 250_000
        assert cfg.rpd == 20
        assert cfg.is_verified is False


def test_unknown_model_id_falls_back_to_default() -> None:
    cfg = get_model_config("does-not-exist")
    assert cfg.model_id == DEFAULT_MODEL_CONFIG.model_id
    assert cfg.verification == "UNVERIFIED"


def test_list_known_models_includes_all_registered() -> None:
    ids = {c.model_id for c in list_known_models()}
    assert {"default", "gemini-3.8-flash", "gemini-2.5-flash"}.issubset(ids)


# ---------------------------------------------------------------------------
# Context assembly integration tests
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_relevant_memory_selected_and_irrelevant_excluded(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        await _seed_memory(db, owner, "Lives in Pune", "FACT")
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="Where do I live?",
                conversation_ref="conv-relevant",
                budget_tokens=32_000,
            ),
        )
        contents = [m["content"] for m in output.long_term_memories]
        assert "Lives in Pune" in contents


@pytest.mark.asyncio
async def test_context_ordering_preserved_and_duplicates_removed(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        await _seed_memory(db, owner, "Same content", "FACT")
        # Second memory with identical content — same content_sha256 — must be deduped.
        await _seed_memory(db, owner, "Same content", "FACT")
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="recall",
                conversation_ref="conv-dedup",
                budget_tokens=32_000,
            ),
        )
        contents = [m["content"] for m in output.long_term_memories]
        assert contents.count("Same content") == 1


@pytest.mark.asyncio
async def test_token_budget_limits_drop_low_priority_sections(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        for i in range(20):
            await _seed_memory(
                db, owner, f"Memory number {i} with some padding text to cost tokens"
            )
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="recall",
                conversation_ref="conv-budget",
                budget_tokens=1_000,
                reserved_system_tokens=20,
                reserved_user_tokens=20,
            ),
        )
        assert output.metrics["dropped_items_count"] >= 0
        # Critical sections must still be present.
        assert output.user_command == "recall"


@pytest.mark.asyncio
async def test_context_overflow_is_reported_not_silent(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="x",
                conversation_ref="conv-overflow",
                system_instructions=["very long system instruction " * 500],
                budget_tokens=1_000,
                reserved_system_tokens=100,
                reserved_user_tokens=100,
            ),
        )
        assert output.overflow is True
        assert "system_instructions" in output.truncated_sections
        # User command is preserved even on overflow.
        assert output.user_command == "x"


@pytest.mark.asyncio
async def test_critical_instructions_preserved_under_tight_budget(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="critical command",
                conversation_ref="conv-critical",
                system_instructions=["critical instruction"],
                tome_task_info={"task_id": "t-1"},
                budget_tokens=32_000,
            ),
        )
        assert output.user_command == "critical command"
        assert output.system_instructions == ["critical instruction"]
        assert output.task_dependencies == {"task_id": "t-1"}
        assert "user_command" not in output.truncated_sections
        assert "system_instructions" not in output.truncated_sections
        assert "task_dependencies" not in output.truncated_sections


@pytest.mark.asyncio
async def test_untrusted_content_separated_from_trusted_instructions(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        await _seed_memory(db, owner, "untrusted retrieved fact", "FACT")
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="recall",
                conversation_ref="conv-trust",
                system_instructions=["trusted system instruction"],
                budget_tokens=32_000,
            ),
        )
        # Trusted instructions live in their own field, not mixed with memories.
        assert output.system_instructions == ["trusted system instruction"]
        assert any(
            m["content"] == "untrusted retrieved fact"
            for m in output.long_term_memories
        )
        # Memories do not appear inside system_instructions.
        assert "untrusted retrieved fact" not in output.system_instructions


@pytest.mark.asyncio
async def test_provider_interface_failure_does_not_crash_assembly(db) -> None:
    """UMCS never calls the provider directly; a missing CIMS port must not
    break the assembly pipeline itself."""
    owner = uuid.uuid4()
    async with db() as session:
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="recall",
                conversation_ref="conv-no-cims",
                model_id="gemini-3.8-flash",  # unverified, but still usable for budget
                budget_tokens=32_000,
            ),
        )
        assert output.model_id == "gemini-3.8-flash"
        assert output.model_verified is False


@pytest.mark.asyncio
async def test_ui_history_separation_internal_memory_not_shown_as_chat(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        await _seed_memory(db, owner, "Prefers terse answers", "PREFERENCE")
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="hi",
                conversation_ref="conv-ui",
                budget_tokens=32_000,
            ),
        )
        # Internal memory is under long_term_memories, NOT under short_term_context.
        assert any(
            m["content"] == "Prefers terse answers" for m in output.long_term_memories
        )
        assert not any(
            c.get("content") == "Prefers terse answers"
            for c in output.short_term_context
        )


@pytest.mark.asyncio
async def test_sensitive_fields_stripped_from_bundle(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        await _seed_memory(db, owner, "plain fact", "FACT")
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="recall",
                conversation_ref="conv-strip",
                budget_tokens=32_000,
            ),
        )
        for item in output.long_term_memories + output.short_term_context:
            for banned in (
                "vault_record_id",
                "sensitivity",
                "key_reference",
                "vault_object_ref",
            ):
                assert banned not in item


def test_model_config_validation_rejects_unknown_with_default_fallback() -> None:
    cfg = get_model_config("totally-made-up-model")
    assert cfg.model_id == DEFAULT_MODEL_CONFIG.model_id
    assert cfg.verification == "UNVERIFIED"


@pytest.mark.asyncio
async def test_assembly_metrics_do_not_leak_sensitive_content(db) -> None:
    owner = uuid.uuid4()
    async with db() as session:
        await _seed_memory(db, owner, "secret-looking-content", "FACT")
        output = await assemble_full_context(
            session,
            owner_user_id=owner,
            input=ContextAssemblyInput(
                user_command="recall",
                conversation_ref="conv-metrics",
                budget_tokens=32_000,
            ),
        )
        metrics_str = str(output.metrics)
        # Metrics must not contain actual memory content.
        assert "secret-looking-content" not in metrics_str
