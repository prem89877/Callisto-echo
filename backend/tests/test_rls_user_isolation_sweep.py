"""Two-user isolation sweep: every user-owned table, discovered from the catalog.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database (the public schema is
dropped). Rows are seeded as the table owner for user A, then user B (``authenticated`` +
``request.jwt.claim.sub``) and ``anon`` try SELECT / UPDATE / DELETE / forged-owner INSERT.
Local PostgreSQL only: this is not a Supabase or staging result.
"""

import asyncio
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from app.core import config as config_module
from tests.test_migrations import make_config
from tests.test_rls_postgres import STUBS, USER_A, USER_B

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

# Tables the spec names explicitly: memory, audit, browser profile, Sensitive Vault.
MUST_BE_SWEPT = {
    "memory_records",
    "umcs_memory_versions",
    "audit_logs",
    "security_audit_events",
    "umcs_sensitive_vault_audit",
    "browser_profiles",
    "umcs_sensitive_vault_records",
    "sensitive_documents",
}
DENIED_MARKERS = ("row-level security", "permission denied", "new row violates")


def _literal(column: dict[str, Any], owner: uuid.UUID) -> str | None:
    name, kind, udt = column["column_name"], column["data_type"], column["udt_name"]
    if name == "user_id":
        return f"'{owner}'::uuid"
    if kind == "uuid":
        return "gen_random_uuid()"
    if name in ("user_scope", "tenant_id"):
        return f"'{owner}'"
    if kind in ("character varying", "text", "character"):
        limit = column.get("character_maximum_length")
        return f"left('seed', {limit})" if limit else "'seed'"
    if kind in ("integer", "bigint", "smallint", "numeric", "real", "double precision"):
        return "1"
    if kind == "boolean":
        return "false"
    if kind.startswith("timestamp"):
        return "now()"
    if kind == "date":
        return "current_date"
    if kind in ("jsonb", "json"):
        return "'{}'"
    if kind == "ARRAY":
        return "'{}'"
    if kind == "bytea":
        return "'\\x00'::bytea"
    if kind == "USER-DEFINED" and str(column.get("fmt", "")).startswith("vector("):
        dim = int(str(column["fmt"])[len("vector(") : -1])
        return f"array_fill(0, ARRAY[{dim}])::vector"
    if kind == "USER-DEFINED":
        return (
            "(SELECT e.enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid "
            f"WHERE t.typname = '{udt}' ORDER BY e.enumsortorder LIMIT 1)::{udt}"
        )
    return None


def _insert_sql(table: str, columns: list[dict[str, Any]], owner: uuid.UUID) -> str | None:
    names, values = [], []
    for column in columns:
        required = (
            column["is_nullable"] == "NO"
            and column["column_default"] is None
            and column["is_generated"] == "NEVER"
            and column["is_identity"] == "NO"
        )
        if not required and column["column_name"] not in ("user_id", "user_scope", "tenant_id"):
            continue
        literal = _literal(column, owner)
        if literal is None:
            return None
        names.append(f'"{column["column_name"]}"')
        values.append(literal)
    return f'INSERT INTO public."{table}" ({", ".join(names)}) VALUES ({", ".join(values)})'


async def _attempt(
    conn: AsyncConnection, role: str, sub: uuid.UUID | None, sql: str
) -> tuple[str, int]:
    """Run one statement as ``role`` in a savepoint: ("ok", rows) or ("denied", 0)."""
    savepoint = await conn.begin_nested()
    try:
        await conn.execute(text(f"SET LOCAL ROLE {role}"))
        if sub is not None:
            await conn.execute(
                text("SELECT set_config('request.jwt.claim.sub', :s, true)"), {"s": str(sub)}
            )
        result = await conn.execute(text(sql))
        count = len(result.all()) if result.returns_rows else result.rowcount
        await savepoint.rollback()
        return "ok", count
    except DBAPIError as exc:
        await savepoint.rollback()
        message = str(exc.orig).lower()
        if not any(marker in message for marker in DENIED_MARKERS):
            raise AssertionError(
                f"unexpected non-denial error for {sql[:80]}: {message[:200]}"
            ) from exc
        return "denied", 0


@pytest.fixture
def migrated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    assert URL is not None
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", URL)

    async def prepare() -> None:
        engine = create_async_engine(URL)
        async with engine.begin() as connection:
            for statement in STUBS:
                await connection.execute(text(statement))
        await engine.dispose()

    asyncio.run(prepare())
    command.upgrade(make_config(), "head")
    return URL


COLUMNS_SQL = """
SELECT c.table_name, c.column_name, c.data_type, c.udt_name, c.is_nullable, c.column_default,
       c.is_generated, c.is_identity, c.character_maximum_length,
       (SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a
         WHERE a.attrelid = ('public.' || quote_ident(c.table_name))::regclass
           AND a.attname = c.column_name) AS fmt
FROM information_schema.columns c
WHERE c.table_schema = 'public' ORDER BY c.table_name, c.ordinal_position
"""


def test_every_user_owned_table_isolates_user_b_and_anon(migrated: str) -> None:
    async def body() -> None:
        engine = create_async_engine(migrated)
        report: dict[str, str] = {}
        failures: list[str] = []
        async with engine.connect() as conn:
            rows = (await conn.execute(text(COLUMNS_SQL))).mappings().all()
            await conn.rollback()
            by_table: dict[str, list[dict[str, Any]]] = {}
            for row in rows:
                by_table.setdefault(row["table_name"], []).append(dict(row))
            owned = sorted(
                t
                for t, cols in by_table.items()
                if any(c["column_name"] == "user_id" for c in cols)
            )
            for table in owned:
                insert_a = _insert_sql(table, by_table[table], USER_A)
                if insert_a is None:
                    report[table] = "UNSEEDABLE (unsupported column type)"
                    failures.append(f"{table}: unseedable")
                    continue
                trans = await conn.begin()
                try:
                    await conn.execute(text("SET LOCAL session_replication_role = replica"))
                    # Seeding only: drop CHECKs for this table inside the transaction (rolled back
                    # below) so generic placeholder values fit; RLS is what is under test.
                    checks = (
                        (
                            await conn.execute(
                                text(
                                    "SELECT conname FROM pg_constraint "
                                    "WHERE conrelid = CAST(:t AS regclass) AND contype = 'c'"
                                ),
                                {"t": f'public."{table}"'},
                            )
                        )
                        .scalars()
                        .all()
                    )
                    for check in checks:
                        await conn.execute(
                            text(f'ALTER TABLE public."{table}" DROP CONSTRAINT "{check}"')
                        )
                    seed = await conn.begin_nested()
                    try:
                        await conn.execute(text(insert_a))
                    except DBAPIError as exc:
                        await seed.rollback()
                        report[table] = f"SEED-FAILED: {str(exc.orig)[:120]}"
                        failures.append(f"{table}: seed failed")
                        continue
                    await seed.commit()
                    probes = {
                        "select": f"SELECT 1 FROM public.\"{table}\" WHERE user_id = '{USER_A}'",
                        "update": f'UPDATE public."{table}" SET user_id = user_id '
                        f"WHERE user_id = '{USER_A}'",
                        "delete": f"DELETE FROM public.\"{table}\" WHERE user_id = '{USER_A}'",
                    }
                    verdicts = []
                    # Positive control: the owner sees the seeded row, so B's empty result is real.
                    own_state, own_count = await _attempt(
                        conn, "authenticated", USER_A, probes["select"]
                    )
                    verdicts.append(f"A.select={own_state}:{own_count}")
                    if table in MUST_BE_SWEPT and own_state == "ok" and own_count == 0:
                        failures.append(f"{table}: owner cannot see own seeded row (vacuous check)")
                    for who, role, sub in (("B", "authenticated", USER_B), ("anon", "anon", None)):
                        for name, sql in probes.items():
                            state, count = await _attempt(conn, role, sub, sql)
                            if state == "ok" and count != 0:
                                failures.append(
                                    f"{table}: {who} {name} touched {count} row(s) of user A"
                                )
                            verdicts.append(f"{who}.{name}={state}:{count}")
                        state, _ = await _attempt(conn, role, sub, insert_a)
                        if state == "ok":
                            failures.append(f"{table}: {who} forged-owner INSERT succeeded")
                        verdicts.append(f"{who}.insert={state}")
                    report[table] = " ".join(verdicts)
                finally:
                    await trans.rollback()
        await engine.dispose()
        for table in sorted(report):
            print(f"{table}: {report[table]}")
        missing = MUST_BE_SWEPT - set(report)
        assert not missing, f"named tables not swept: {sorted(missing)}"
        assert not failures, "\n".join(failures)

    asyncio.run(body())


def test_ownerless_tables_are_closed_to_anon_and_api_role_policies(migrated: str) -> None:
    """Tables without user_id (AISL / admin evidence) must not be reachable via API roles."""

    async def body() -> None:
        engine = create_async_engine(migrated)
        async with engine.connect() as conn:
            leaks = (
                (
                    await conn.execute(
                        text(
                            """
SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version'
  AND NOT EXISTS (SELECT 1 FROM information_schema.columns k
                  WHERE k.table_schema = 'public' AND k.table_name = c.relname
                    AND k.column_name = 'user_id')
  AND EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public'
              AND p.tablename = c.relname
              AND p.roles && ARRAY['anon', 'authenticated', 'public']::name[])
ORDER BY 1"""
                        )
                    )
                )
                .scalars()
                .all()
            )
            anon_access = (
                (
                    await conn.execute(
                        text(
                            """
SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'alembic_version'
  AND (has_table_privilege('anon', c.oid, 'SELECT')
       OR has_table_privilege('anon', c.oid, 'INSERT')
       OR has_table_privilege('anon', c.oid, 'UPDATE')
       OR has_table_privilege('anon', c.oid, 'DELETE'))
ORDER BY 1"""
                        )
                    )
                )
                .scalars()
                .all()
            )
        await engine.dispose()
        assert not leaks, f"ownerless tables with API-role policies: {list(leaks)}"
        assert not anon_access, f"anon holds privileges on: {list(anon_access)}"

    asyncio.run(body())
