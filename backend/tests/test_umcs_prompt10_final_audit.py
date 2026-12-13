"""UMCS Prompt 10 - final integration audit regressions and ownership guards.

Part A uses only the standard library (runs without SQLAlchemy/pytest plugins).
Part B needs the repo's SQLAlchemy + aiosqlite test dependencies.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
UMCS = BACKEND / "app" / "umcs"


def _src(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _umcs_py() -> list[Path]:
    return sorted(UMCS.glob("*.py"))


# ----------------------------------------------------------------- U1 UUIDv7
def test_uuid7_is_version7_rfc4122_variant_unique_and_monotonic() -> None:
    from app.umcs.identity import uuid7

    values = [uuid7() for _ in range(5000)]
    assert all(v.version == 7 and v.variant == uuid.RFC_4122 for v in values)
    assert len({*values}) == len(values)
    assert values == sorted(values)


# ------------------------------------------- notification mapping fails closed
class _Resolver:
    def __init__(self, result=None, error: Exception | None = None) -> None:
        self.result, self.error, self.calls = result, error, []

    async def resolve_authenticated_recipient(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.result


def _resolve(resolver, **over):
    from app.umcs.notification_recipient import resolve_notification_recipient

    args = dict(
        resolver=resolver,
        authenticated_platform_subject="srem",
        producer_identity="producer",
        event_reference="evt-1",
    )
    args.update(over)
    return asyncio.run(resolve_notification_recipient(**args))


def _denied(resolver, **over) -> bool:
    from app.umcs.notification_recipient import RecipientMappingUnavailable

    try:
        _resolve(resolver, **over)
    except RecipientMappingUnavailable:
        return True
    return False


def test_recipient_mapping_fails_closed_when_missing_ambiguous_or_erroring() -> None:
    from app.umcs.notification_recipient import ResolvedRecipient

    u = str(uuid.uuid4())
    ok = ResolvedRecipient(user_id=u, tenant_id=u, mapping_ref="m1")
    assert _denied(None)
    assert _denied(_Resolver([]))
    assert _denied(_Resolver([ok, ok]))
    assert _denied(_Resolver(error=RuntimeError("db down")))
    assert _denied(_Resolver("not-a-list"))
    assert _denied(_Resolver([ok]), authenticated_platform_subject=None)
    assert _denied(_Resolver([ok]), producer_identity="")
    assert _denied(_Resolver([ResolvedRecipient(user_id=u, tenant_id="other", mapping_ref="m")]))
    assert _denied(_Resolver([ResolvedRecipient(user_id=u, tenant_id=u, mapping_ref="")]))


def test_recipient_claimed_user_id_is_never_used_as_evidence() -> None:
    from app.umcs.notification_recipient import ResolvedRecipient

    u = str(uuid.uuid4())
    resolver = _Resolver([ResolvedRecipient(user_id=u, tenant_id=u, mapping_ref="m1")])
    got = _resolve(resolver, claimed_user_id=str(uuid.uuid4()))
    assert got.user_id == u
    assert all("claimed_user_id" not in call for call in resolver.calls)


def test_recipient_contract_stays_unresolved_not_finalized() -> None:
    from app.umcs.notification_recipient import UNRESOLVED_PLATFORM_REFERENCES

    assert UNRESOLVED_PLATFORM_REFERENCES == "[VALIDATE WITH UMCS/platform owner]"


# --------------------------------------------------- retention (U7) spot checks
def test_retention_30_days_and_protected_task_states() -> None:
    from app.umcs.retention_policy import (
        TEMPORARY_RETENTION_DAYS,
        task_context_is_protected,
        temporary_expiry,
    )

    anchor = datetime(2026, 1, 1, tzinfo=UTC)
    assert TEMPORARY_RETENTION_DAYS == 30
    assert (temporary_expiry(completed_at=anchor) - anchor).days == 30
    for state in ("ACTIVE", "RUNNING", "PAUSED", "RESUMABLE", "PENDING"):
        assert task_context_is_protected(state, "COMPLETED")
    assert task_context_is_protected(None, None)
    assert not task_context_is_protected("COMPLETED", "FAILED", task_ref="t", run_ref="r")


# ------------------------------------------------ ownership / duplication guards
def test_umcs_does_not_import_other_architectures_state_machines() -> None:
    forbidden = re.compile(r"^\s*(?:from|import)\s+app\.(?:tome|wore|srem)\b", re.M)
    for path in _umcs_py():
        assert not forbidden.search(_src(path)), path.name


def test_umcs_does_not_use_service_role_or_provider_sdks() -> None:
    bad = re.compile(
        r"SUPABASE_SERVICE|service_role_key|create_client\(|google\.generativeai|"
        r"import\s+openai|import\s+anthropic|api\.openai\.com|generativelanguage",
        re.I,
    )
    for path in _umcs_py():
        assert not bad.search(_src(path)), path.name


def test_umcs_has_no_second_authorization_engine_or_classifier() -> None:
    for path in _umcs_py():
        text = _src(path)
        assert not re.search(
            r"class\s+\w*(?:PolicyDecision|PermitEngine|AuthorizationEngine)\b", text
        ), path.name
        assert not re.search(
            r"^\s*def\s+(?:authorize|check_permission|classify_sensitivity)\w*\(", text, re.M
        ), path.name
    # The only UMCS-local detector is the documented fail-closed storage guard.
    assert "AISL still owns detection/classification" in _src(UMCS / "secret_guard.py")


def test_umcs_does_not_define_task_lifecycle_states_for_tome_or_wore() -> None:
    text = _src(UMCS / "retention_policy.py")
    assert "Task/run lifecycle remains authoritative in TOME/WORE" in text
    for path in _umcs_py():
        assert not re.search(
            r"class\s+Task(?:State|Status)\b|class\s+Run(?:State|Status)\b", _src(path)
        ), path.name


def test_umcs_defines_no_own_sensitive_mapping_and_uses_canonical_classes_only() -> None:
    for path in _umcs_py():
        text = _src(path)
        assert not re.search(r"[\"']SENSITIVE[\"']\s*:\s*Classification", text), path.name
        assert not re.search(r"class\s+Classification\b", text), path.name
    from_map = _src(BACKEND / "app" / "security" / "data_protection.py")
    assert '"EXTRA-SENSITIVE": Classification.SECRET' in from_map
    # Owner decision (12 Dec 2026): the single legacy mapping lives in data_protection.py.
    assert '"SENSITIVE": Classification.CONFIDENTIAL' in from_map


def test_every_raw_umcs_retrieval_sql_is_owner_tenant_scoped() -> None:
    for name in ("retrieval.py", "lifecycle.py"):
        text = _src(UMCS / name)
        for block in re.findall(r"FROM umcs_memory_embeddings e.*?LIMIT :limit", text, re.S):
            assert "e.user_id = :owner" in block and "e.tenant_id = :tenant" in block
        for block in re.findall(r"FROM memory_records m\s+WHERE.*?LIMIT :limit", text, re.S):
            assert "m.user_id = :owner" in block and "m.tenant_id = :tenant" in block


def test_every_retrieval_sql_excludes_vault_secret_quarantined_and_blocked() -> None:
    sites = 0
    for name in ("retrieval.py", "lifecycle.py"):
        text = _src(UMCS / name)
        for block in re.findall(r"WHERE\s+(?:e|m)\.user_id = :owner.*?LIMIT :limit", text, re.S):
            sites += 1
            assert "m.vault_record_id IS NULL" in block
            assert "NOT IN ('CONFIDENTIAL', 'SECRET')" in block
            assert "<> 'QUARANTINED'" in block
            assert "m.source_trust <> 'BLOCKED'" in block
    assert sites >= 3


def test_assemble_context_orm_query_excludes_quarantined_and_blocked() -> None:
    text = _src(UMCS / "lifecycle.py")
    body = text.split("async def assemble_context(", 1)[1].split("\nasync def ", 1)[0]
    assert 'MemoryRecord.trust_status != "QUARANTINED"' in body
    assert 'MemoryRecord.source_trust != "BLOCKED"' in body


def test_attach_user_context_checks_dialect_before_transaction_state() -> None:
    text = _src(BACKEND / "app" / "db" / "rls.py")
    body = text.split("def attach_user_context(", 1)[1].split("\nasync def ", 1)[0]
    assert body.index('dialect.name != "postgresql"') < body.index("in_transaction()")


# ------------------------------------------------------ Part B (DB-backed)
@pytest.mark.asyncio
async def test_assemble_context_skips_quarantined_and_blocked_memories() -> None:
    pytest.importorskip("aiosqlite")
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db import models  # noqa: F401
    from app.db.base import Base
    from app.db.models.user_data import MemoryRecord
    from app.umcs.lifecycle import assemble_context
    from app.umcs.repository import create_memory
    from app.umcs.schemas import MemoryCreate

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    owner = uuid.uuid4()
    ids: dict[str, uuid.UUID] = {}
    try:
        for label in ("ok", "quarantined", "blocked"):
            async with factory() as session:
                record = await create_memory(
                    session,
                    owner_user_id=owner,
                    payload=MemoryCreate(memory_type="PREFERENCE", content=f"pref {label}"),
                )
                ids[label] = record.memory_id
        async with factory() as session:
            rows = (
                await session.scalars(select(MemoryRecord).where(MemoryRecord.user_id == owner))
            ).all()
            for row in rows:
                if row.memory_id == ids["quarantined"]:
                    row.trust_status = "QUARANTINED"
                if row.memory_id == ids["blocked"]:
                    row.source_trust = "BLOCKED"
            await session.commit()
        async with factory() as session:
            bundle = await assemble_context(session, owner_user_id=owner, conversation_ref="c1")
        seen = {m["memory_id"] for m in bundle["long_term"]}
        assert str(ids["ok"]) in seen
        assert str(ids["quarantined"]) not in seen
        assert str(ids["blocked"]) not in seen
    finally:
        await engine.dispose()
