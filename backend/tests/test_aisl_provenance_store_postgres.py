"""Shared PostgreSQL provenance store (migration 0032, G5) on real PostgreSQL.

Needs TEST_POSTGRES_URL (a throw-away database; the fixtures DROP and recreate ``public``). The
round-trip test also needs MIGRATION_ROUNDTRIP_URL (a second, fresh, empty database).
"""

import asyncio
import dataclasses
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.aisl.memory_security import MemoryKind
from app.aisl.provenance_signing import ProvenanceKeyRing
from app.aisl.provenance_store_pg import (
    PostgresProvenanceStore,
    ProvenanceQuotaError,
    ProvenanceStoreError,
)
from app.aisl.provenance_verifier import ProvenanceVerifier
from app.aisl.runtime import build_aisl_ingress
from app.aisl.types import ProvenanceMetadata
from app.auth.models import AuthenticatedUser
from app.core import config as config_module
from app.core.exceptions import AppError
from app.umcs.extraction import (
    ExtractedMemory,
    ExtractionRejected,
    OriginType,
    SourceTrust,
    UMCSExtractionPipeline,
)
from app.umcs.memory_guard import build_user_provenance
from tests.helpers import SettingsFactory
from tests.test_aisl_postgres_integration import (  # noqa: F401  (fixtures and helpers)
    URL,
    engine,
    factory,
    migrated,
)
from tests.test_migrations import make_config
from tests.test_rls_postgres import STUBS

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")
ROUNDTRIP_URL = os.environ.get("MIGRATION_ROUNDTRIP_URL")
RING = ProvenanceKeyRing(b"1" * 32)
TABLE = "public.aisl_provenance_records"
PUT_SQL = "SELECT public.aisl_provenance_put(:o, :s, CAST(:r AS jsonb), :h, :ttl, :mx)"


def _tag(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _sha(seed: str) -> str:
    import hashlib

    return hashlib.sha256(seed.encode()).hexdigest()


def _rec(owner: str, source_id: str, sha: str | None = None) -> ProvenanceMetadata:
    return RING.sign(
        ProvenanceMetadata(
            source_id=source_id,
            source_kind="webpage",
            captured_at="2026-12-20T00:00:00+00:00",
            owner=owner,
            content_sha256=sha or _sha(source_id),
        )
    )


def _args(record: ProvenanceMetadata, **over) -> dict:
    args = {
        "o": record.owner,
        "s": record.source_id,
        "r": json.dumps(dataclasses.asdict(record)),
        "h": record.content_sha256,
        "ttl": 3600,
        "mx": 100,
    }
    args.update(over)
    return args


async def _exec(factory, sql: str, **params) -> None:  # noqa: F811
    async with factory() as s:
        try:
            await s.execute(text(sql), params)
            await s.commit()
        except DBAPIError:
            await s.rollback()
            raise


async def _scalar(factory, sql: str, **params):  # noqa: F811
    async with factory() as s:
        return (await s.execute(text(sql), params)).scalar_one()


async def _count(factory, owner: str) -> int:  # noqa: F811
    return int(await _scalar(factory, f"SELECT count(*) FROM {TABLE} WHERE owner=:o", o=owner))


async def _expire(factory, owner: str, source_id: str | None = None) -> None:  # noqa: F811
    """Backdate retention_until (the replace marker is the only open UPDATE path, key unchanged)."""
    async with factory() as s:
        await s.execute(text("SELECT set_config('aisl.provenance_replace','on',true)"))
        await s.execute(
            text(
                f"UPDATE {TABLE} SET retention_until = now() - interval '1 hour' "
                "WHERE owner=:o AND (CAST(:s AS text) IS NULL OR source_id=:s)"
            ),
            {"o": owner, "s": source_id},
        )
        await s.commit()


async def _as_role(engine, role: str, sql: str, **params):  # noqa: F811
    async with engine.connect() as conn:
        await conn.execute(text(f"SET LOCAL ROLE {role}"))
        result = await conn.execute(text(sql), params)
        value = result.scalar_one_or_none()
        await conn.rollback()
        return value


def _store(factory, **kw) -> PostgresProvenanceStore:  # noqa: F811
    return PostgresProvenanceStore(factory, **kw)


# ------------------------------------------------------------------ two workers / restart
@pytest.mark.asyncio
async def test_two_workers_share_one_store_and_survive_restart(migrated) -> None:  # noqa: F811
    owner, sid = _tag("own"), _tag("src")
    engines = [create_async_engine(URL) for _ in range(3)]
    try:
        worker_a, worker_b, restarted = (
            _store(async_sessionmaker(e, expire_on_commit=False)) for e in engines
        )
        record = _rec(owner, sid)
        await worker_a.put(record)
        assert await worker_b.get(sid, owner=owner) == record
        await engines[0].dispose()  # worker A "restarts": a brand-new engine still sees the row
        assert await restarted.get(sid, owner=owner) == record
        assert await restarted.get(sid, owner=_tag("other")) is None
    finally:
        for e in engines:
            await e.dispose()


@pytest.mark.asyncio
async def test_verifier_end_to_end_with_pg_store_and_tamper(factory) -> None:  # noqa: F811
    store, owner, sid = _store(factory), _tag("own"), _tag("src")
    ingress = build_aisl_ingress(jailbreak_aware=True, keyring=RING, provenance_store=store)
    result = await ingress.inspect(
        content="hello world", source_id=sid, source_kind="webpage", owner=owner
    )
    sha = result.request.provenance.content_sha256
    assert sha
    verify = ProvenanceVerifier(RING, store)
    assert await verify(source_id=sid, tenant_id=owner, content_sha256=sha) is True
    assert await verify(source_id=sid, tenant_id=_tag("x"), content_sha256=sha) is False
    assert await verify(source_id=sid, tenant_id=owner, content_sha256="0" * 64) is False
    # A DB-level tamper (trust flipped inside the jsonb) is caught by the HMAC on read.
    async with factory() as s:
        await s.execute(text("SELECT set_config('aisl.provenance_replace','on',true)"))
        await s.execute(
            text(
                f"UPDATE {TABLE} SET record = jsonb_set(record, '{{trust_status}}', "
                "'\"VERIFIED\"') WHERE owner=:o AND source_id=:s"
            ),
            {"o": owner, "s": sid},
        )
        await s.commit()
    assert await verify(source_id=sid, tenant_id=owner, content_sha256=sha) is False


@pytest.mark.asyncio
async def test_unsigned_or_malformed_records_are_never_returned(factory) -> None:  # noqa: F811
    store, owner = _store(factory), _tag("own")
    with pytest.raises(ValueError):
        await store.put(dataclasses.replace(_rec(owner, "s1"), signature=None))
    with pytest.raises(ValueError):
        await store.put(dataclasses.replace(_rec(owner, "s1"), owner=None))
    with pytest.raises(ValueError):
        await store.put(_rec(owner, "x" * 257))
    # Extra/unknown keys in the stored jsonb are a miss, not a record.
    record = _rec(owner, "s2")
    doc = {**dataclasses.asdict(record), "evil": "1"}
    await _exec(factory, PUT_SQL, **_args(record, r=json.dumps(doc)))
    assert await store.get("s2", owner=owner) is None


@pytest.mark.asyncio
async def test_error_messages_are_content_free(factory) -> None:  # noqa: F811
    broken = PostgresProvenanceStore(
        async_sessionmaker(create_async_engine("postgresql+asyncpg://x:y@127.0.0.1:1/none"))
    )
    record = _rec(_tag("own"), "secret-source-id")
    with pytest.raises(ProvenanceStoreError) as put_err:
        await broken.put(record)
    with pytest.raises(ProvenanceStoreError) as get_err:
        await broken.get("secret-source-id", owner="o")
    for err in (put_err.value, get_err.value):
        assert "secret-source-id" not in str(err) and err.__cause__ is None
        assert "signature" not in str(err)


# ------------------------------------------------------------------ owner scope / replace / quota
@pytest.mark.asyncio
async def test_same_source_id_other_owner_is_a_separate_row(factory) -> None:  # noqa: F811
    store, sid = _store(factory), _tag("shared")
    a, b = _tag("a"), _tag("b")
    rec_a, rec_b = _rec(a, sid, _sha("A")), _rec(b, sid, _sha("B"))
    await store.put(rec_a)
    await store.put(rec_b)  # B reuses A's source_id: must not overwrite or replace A
    assert await store.get(sid, owner=a) == rec_a
    assert await store.get(sid, owner=b) == rec_b
    assert await _count(factory, a) == 1 and await _count(factory, b) == 1


@pytest.mark.asyncio
async def test_same_owner_replace_with_new_content_works(factory) -> None:  # noqa: F811
    store, owner, sid = _store(factory), _tag("own"), _tag("src")
    await store.put(_rec(owner, sid, _sha("v1")))
    newer = _rec(owner, sid, _sha("v2"))
    await store.put(newer)
    assert await store.get(sid, owner=owner) == newer
    assert await _count(factory, owner) == 1


@pytest.mark.asyncio
async def test_quota_per_owner(factory) -> None:  # noqa: F811
    store, owner = _store(factory, max_per_owner=3), _tag("own")
    for index in range(3):
        await store.put(_rec(owner, f"s{index}"))
    with pytest.raises(ProvenanceQuotaError):
        await store.put(_rec(owner, "s3"))
    await store.put(_rec(owner, "s1", _sha("again")))  # replacing an existing key is fine
    await store.put(_rec(_tag("other"), "s0"))  # other owners are unaffected
    assert await _count(factory, owner) == 3
    await _expire(factory, owner)  # expired rows free the quota
    await store.put(_rec(owner, "s9"))
    assert await _count(factory, owner) == 1


@pytest.mark.asyncio
async def test_expired_rows_hidden_and_purge_removes_only_them(factory) -> None:  # noqa: F811
    store, owner = _store(factory), _tag("own")
    for sid in ("old1", "old2", "live"):
        await store.put(_rec(owner, sid))
    await _expire(factory, owner, "old1")
    await _expire(factory, owner, "old2")
    assert await store.get("old1", owner=owner) is None
    assert await store.get("live", owner=owner) is not None
    assert await store.purge_expired() >= 2
    assert await _count(factory, owner) == 1


@pytest.mark.asyncio
async def test_injection_like_source_id_is_inert(factory) -> None:  # noqa: F811
    store, owner, sid = _store(factory), _tag("own"), "'; DROP TABLE x;--"
    record = _rec(owner, sid)
    await store.put(record)
    assert await store.get(sid, owner=owner) == record
    assert await _scalar(factory, f"SELECT count(*) FROM {TABLE}") >= 1


@pytest.mark.asyncio
async def test_table_has_no_content_column(factory) -> None:  # noqa: F811
    async with factory() as s:
        rows = await s.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema='public' AND table_name='aisl_provenance_records'"
            )
        )
        cols = {row[0] for row in rows}
    assert cols == {
        "owner",
        "source_id",
        "record",
        "content_sha256",
        "created_at",
        "retention_until",
    }


# ------------------------------------------------------------------ function argument checks
@pytest.mark.asyncio
async def test_put_function_rejects_mismatched_or_invalid_args(factory) -> None:  # noqa: F811
    owner, sid = _tag("own"), _tag("src")
    record = _rec(owner, sid)
    base = _args(record)
    doc = dataclasses.asdict(record)
    bad_cases = [
        {"o": _tag("other")},  # record owner != p_owner
        {"s": _tag("other-src")},  # record source_id != p_source_id
        {"h": _sha("different")},  # record hash != p_sha
        {"r": json.dumps({**doc, "signature": ""})},  # unsigned
        {"r": json.dumps({**doc, "signature": None})},
        {"r": json.dumps([1, 2])},  # not an object
        {"ttl": 0},
        {"ttl": 604_801},  # TTL cap is 7 days
        {"mx": 0},
        {"o": ""},
    ]
    for override in bad_cases:
        with pytest.raises(DBAPIError):
            await _exec(factory, PUT_SQL, **{**base, **override})
    assert await _count(factory, owner) == 0
    await _exec(factory, PUT_SQL, **{**base, "ttl": 604_800})  # the cap itself is allowed
    assert await _count(factory, owner) == 1


# ------------------------------------------------------------------ trigger / grants / RLS
@pytest.mark.asyncio
async def test_direct_mutation_is_blocked_even_for_the_table_owner(factory) -> None:  # noqa: F811
    store, owner = _store(factory), _tag("own")
    await store.put(_rec(owner, "live"))
    await store.put(_rec(owner, "old"))
    await _expire(factory, owner, "old")
    attempts = [
        (f"UPDATE {TABLE} SET content_sha256='x' WHERE owner=:o", False),
        (f"UPDATE {TABLE} SET source_id='moved' WHERE owner=:o AND source_id='live'", True),
        (f"UPDATE {TABLE} SET owner='thief' WHERE owner=:o", True),
        (f"DELETE FROM {TABLE} WHERE owner=:o AND source_id='live'", False),
        (f"DELETE FROM {TABLE} WHERE owner=:o AND source_id='live'", True),
        (f"DELETE FROM {TABLE} WHERE owner=:o AND source_id='old'", False),
        (f"TRUNCATE {TABLE}", False),
        (f"TRUNCATE {TABLE}", True),
    ]
    for sql, marker in attempts:
        async with factory() as s:
            with pytest.raises(DBAPIError):
                if marker:
                    for name in ("aisl.provenance_purge", "aisl.provenance_replace"):
                        await s.execute(text(f"SELECT set_config('{name}','on',true)"))
                await s.execute(text(sql), {"o": owner} if ":o" in sql else {})
            await s.rollback()
    assert await _count(factory, owner) == 2
    async with factory() as s:  # expired + purge marker: the only open DELETE path
        await s.execute(text("SELECT set_config('aisl.provenance_purge','on',true)"))
        await s.execute(
            text(f"DELETE FROM {TABLE} WHERE owner=:o AND source_id='old'"), {"o": owner}
        )
        await s.commit()
    assert await _count(factory, owner) == 1


@pytest.mark.asyncio
async def test_functions_leave_no_marker_behind(factory) -> None:  # noqa: F811
    owner = _tag("own")
    async with factory() as s:
        await s.execute(text(PUT_SQL), _args(_rec(owner, "s2")))
        await s.execute(text("SELECT public.aisl_provenance_purge_expired()"))
        got = (
            await s.execute(
                text(
                    "SELECT current_setting('aisl.provenance_purge', true), "
                    "current_setting('aisl.provenance_replace', true)"
                )
            )
        ).one()
        await s.rollback()
    assert set(got) <= {"off", "", None}


@pytest.mark.asyncio
async def test_roles_rls_and_grants(engine, factory) -> None:  # noqa: F811
    owner, sid = _tag("own"), _tag("src")
    record = _rec(owner, sid)
    await _store(factory).put(record)
    select = f"SELECT count(*) FROM {TABLE}"
    for role in ("anon", "authenticated"):
        for sql, params in (
            (select, {}),
            (PUT_SQL, _args(record)),
            ("SELECT public.aisl_provenance_purge_expired()", {}),
            (f"DELETE FROM {TABLE}", {}),
        ):
            with pytest.raises(DBAPIError):
                await _as_role(engine, role, sql, **params)
    assert await _as_role(engine, "service_role", select) >= 1
    assert await _as_role(engine, "service_role", PUT_SQL, **_args(_rec(owner, "fn"))) is None
    direct = [
        f"INSERT INTO {TABLE}(owner, source_id, record, content_sha256, retention_until) "
        "VALUES ('o','s','{}','h', now())",
        f"UPDATE {TABLE} SET content_sha256='x'",
        f"DELETE FROM {TABLE}",
        f"TRUNCATE {TABLE}",
    ]
    for sql in direct:
        with pytest.raises(DBAPIError):
            await _as_role(engine, "service_role", sql)
    flags = await _scalar(
        factory,
        "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
        "WHERE oid = 'public.aisl_provenance_records'::regclass",
    )
    assert flags is True


# ------------------------------------------------------------------ integration with UMCS
def _request(settings, store):
    state = SimpleNamespace(settings=settings, aisl_provenance_store=store)
    return SimpleNamespace(app=SimpleNamespace(state=state))


def _user() -> AuthenticatedUser:
    return AuthenticatedUser(
        id=uuid.uuid4(),
        role="authenticated",
        token_expires_at=datetime.now(UTC) + timedelta(hours=1),
    )


@pytest.mark.asyncio
async def test_memory_guard_registers_record_in_pg_store(
    factory,  # noqa: F811
    make_settings: SettingsFactory,
) -> None:
    settings = make_settings(aisl_provenance_signing_key="k" * 40)
    store, user = _store(factory), _user()
    request = _request(settings, store)
    for content in ("create", "patch", "rollback"):  # same builder for POST/PATCH/rollback
        attrs = await build_user_provenance(
            request,  # type: ignore[arg-type]
            user,
            content,
            instruction_like=False,
        )
        prov = attrs.provenance
        stored = await store.get(prov["source_id"], owner=str(user.id))
        assert stored is not None and stored.content_sha256 == prov["content_sha256"]
        assert prov["signed"] is True
        assert await store.get(prov["source_id"], owner=_tag("foreign")) is None


@pytest.mark.asyncio
async def test_extraction_require_provenance_with_pg_store(factory) -> None:  # noqa: F811
    store, owner = _store(factory), uuid.uuid4()
    pipeline = UMCSExtractionPipeline(
        extractor=None,
        aasf_authorize=None,
        verify_provenance=ProvenanceVerifier(RING, store),
        require_provenance=True,
    )

    def cand(source_ref: str, content: str) -> ExtractedMemory:
        return ExtractedMemory(
            content=content,
            memory_type=MemoryKind.USER_PREFERENCE,
            origin_type=OriginType.USER,
            source_ref=source_ref,
            relevance=0.9,
        )

    await store.put(_rec(str(owner), "reg-1", _sha("registered text")))
    ok = await pipeline.determine_source_trust(
        owner=owner, candidate=cand("reg-1", "registered text")
    )
    assert ok is SourceTrust.VERIFIED
    cases = [
        (owner, cand("missing", "registered text")),
        (uuid.uuid4(), cand("reg-1", "registered text")),
        (owner, cand("reg-1", "changed text")),
    ]
    for who, candidate in cases:
        with pytest.raises(ExtractionRejected) as caught:
            await pipeline.determine_source_trust(owner=who, candidate=candidate)
        assert caught.value.reason == "provenance_unverified"


@pytest.mark.asyncio
async def test_production_without_shared_store_refuses_memory_writes(
    make_settings: SettingsFactory,
) -> None:
    from tests.test_aisl_provenance_keyring import PROD

    settings = make_settings(**PROD, aisl_provenance_signing_key="k" * 40)
    with pytest.raises(AppError) as caught:
        await build_user_provenance(
            _request(settings, None),  # type: ignore[arg-type]
            _user(),
            "text",
            instruction_like=False,
        )
    assert caught.value.status_code == 503 and caught.value.code == "provenance_unavailable"


# ------------------------------------------------------------------ migration round trip
async def _state(eng) -> tuple[str | None, bool]:
    async with eng.connect() as conn:
        rev = (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()
        table = (
            await conn.execute(text("SELECT to_regclass('public.aisl_provenance_records')"))
        ).scalar()
        fn = (
            await conn.execute(
                text("SELECT count(*) FROM pg_proc WHERE proname LIKE 'aisl_provenance_%'")
            )
        ).scalar()
    return rev, bool(table) and fn == 3


@pytest.mark.skipif(not ROUNDTRIP_URL, reason="MIGRATION_ROUNDTRIP_URL not set (fresh DB)")
def test_migration_0032_upgrade_downgrade_upgrade_on_fresh_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert ROUNDTRIP_URL is not None and ROUNDTRIP_URL != URL
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", ROUNDTRIP_URL)

    async def run(fn):
        eng = create_async_engine(ROUNDTRIP_URL)
        try:
            return await fn(eng)
        finally:
            await eng.dispose()

    async def prepare(eng) -> None:
        async with eng.begin() as conn:
            for statement in STUBS:
                await conn.execute(text(statement))

    asyncio.run(run(prepare))
    cfg = make_config()
    command.upgrade(cfg, "0032")
    assert asyncio.run(run(_state)) == ("0032", True)
    command.downgrade(cfg, "-1")
    assert asyncio.run(run(_state)) == ("0031", False)
    command.upgrade(cfg, "0032")
    assert asyncio.run(run(_state)) == ("0032", True)


# ------------------------------------------------------------------ lifespan wiring
def test_lifespan_attaches_pg_store_and_restores_placeholders_on_shutdown(
    migrated,  # noqa: F811
    make_settings: SettingsFactory,
) -> None:
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app(make_settings(database_url=URL, aisl_provenance_signing_key="k" * 40))
    before = app.state.aisl_provenance_store  # in-memory placeholder (non-production)
    with TestClient(app):
        store = app.state.aisl_provenance_store
        assert isinstance(store, PostgresProvenanceStore)
        assert app.state.aisl_provenance_verifier is not None
        assert app.state.aisl_external_ingress is not None
    assert app.state.aisl_provenance_store is before
