"""AISL PostgreSQL drills not covered elsewhere: concurrent duplicate alerts and pgvector ACL.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database (schema is dropped by
the shared fixture). Local PostgreSQL only: not Supabase, not staging.
"""

import asyncio
import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.aisl.security_monitoring import (
    AislSecurityAlert,
    SecurityEventInput,
    evaluate_detection_rules,
    record_security_event,
)
from app.db.rls import attach_user_context
from app.umcs.embedding_engine import CIMSVector, generate_and_store_embedding
from app.umcs.repository import create_memory
from app.umcs.schemas import MemoryCreate
from tests.test_aisl_postgres_integration import (  # noqa: F401  (fixtures)
    URL,
    _as_role,
    _tenant,
    engine,
    factory,
    migrated,
)

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")


class _Cims:
    model, version = "pg-model", "v1"

    async def generate_embedding(self, **kw) -> CIMSVector:
        vec = [0.0] * 1536
        vec[0] = 1.0
        return CIMSVector(
            model=kw.get("target_model") or self.model,
            version=kw.get("target_version") or self.version,
            dimensions=1536,
            vector=vec,
        )


@pytest.mark.asyncio
async def test_concurrent_duplicate_alerts_collapse_to_one_row(factory) -> None:  # noqa: F811
    tenant = _tenant("dup")
    n = 10

    async def one() -> str:
        async with factory() as s:
            ev = await record_security_event(
                s,
                SecurityEventInput(
                    source_component="AISL",
                    threat_type="PROMPT_INJECTION",
                    severity="HIGH",
                    action_taken="blocked",
                    tenant_id=tenant,
                ),
            )
            await s.commit()  # the event is durable before rules run, as in safe_record_event
            try:
                await evaluate_detection_rules(s, ev)
                await s.commit()
            except Exception as exc:  # surfaced below, not hidden
                return type(exc).__name__
            return "ok"

    results = await asyncio.gather(*(one() for _ in range(n)))
    async with factory() as s:
        rows = (
            await s.scalars(select(AislSecurityAlert).where(AislSecurityAlert.tenant_id == tenant))
        ).all()
    assert len(rows) == 1, (len(rows), results)
    assert set(results) == {"ok"}, results
    assert rows[0].occurrence_count >= 3, rows[0].occurrence_count  # rule threshold is 3


@pytest.mark.asyncio
async def test_pgvector_embeddings_acl_and_cross_user_search(engine, factory) -> None:  # noqa: F811
    a, b = uuid.uuid4(), uuid.uuid4()
    async with factory() as s:
        for uid in (a, b):
            await s.execute(text("INSERT INTO auth.users VALUES (:i)"), {"i": uid})
        await s.commit()
    for uid, content in ((a, "alpha note"), (b, "bravo note")):
        s: AsyncSession = factory()
        assert attach_user_context(s, uid)
        async with s:
            rec = await create_memory(
                s, owner_user_id=uid, payload=MemoryCreate(memory_type="FACT", content=content)
            )
            await generate_and_store_embedding(
                s, owner_user_id=uid, memory_id=rec.memory_id, cims=_Cims()
            )
    tbl = "umcs_memory_embeddings"
    async with engine.connect() as conn:
        row = (
            await conn.execute(
                text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname=:t"),
                {"t": tbl},
            )
        ).one()
        assert row[0] is True
        for role in ("anon", "service_role"):
            for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                ok = (
                    await conn.execute(
                        text("SELECT has_table_privilege(:r, :t, :p)"),
                        {"r": role, "t": tbl, "p": priv},
                    )
                ).scalar()
                assert ok is False, (role, priv)
    # authenticated: own rows only, including through a nearest-neighbour ORDER BY query
    knn = f"SELECT count(*) FROM {tbl}"
    knn_order = (
        f"SELECT user_id FROM {tbl} ORDER BY embedding <=> "
        f"(SELECT embedding FROM {tbl} LIMIT 1) LIMIT 10"
    )
    async with engine.connect() as conn:
        tx = await conn.begin()
        await conn.execute(text("SET LOCAL ROLE authenticated"))
        await conn.execute(
            text("SELECT set_config('request.jwt.claim.sub', :u, true)"), {"u": str(a)}
        )
        assert (await conn.execute(text(knn))).scalar() == 1
        owners = {r[0] for r in (await conn.execute(text(knn_order))).all()}
        assert owners == {a}
        await tx.rollback()
    assert not await _as_role(engine, "anon", f"SELECT 1 FROM {tbl} LIMIT 1")
    assert not await _as_role(engine, "service_role", f"SELECT 1 FROM {tbl} LIMIT 1")
