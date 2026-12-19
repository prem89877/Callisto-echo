"""Append-only audit tables on real PostgreSQL: UPDATE and DELETE are refused for the table owner.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database (the public schema is
dropped). The tables are found from their triggers, so a new append-only table is covered at once.
A row is seeded with triggers off, triggers are switched back on, then UPDATE and DELETE are
tried as the owner, with and without the backend's ``app.aasf_internal_write`` marker. Local
PostgreSQL only: not Supabase, not staging.
"""

import asyncio
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from tests.test_rls_postgres import USER_A
from tests.test_rls_user_isolation_sweep import (  # noqa: F401  (fixture)
    COLUMNS_SQL,
    URL,
    _insert_sql,
    migrated,
)

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

MARKERS = ("append", "immutab", "no_update", "deny")


def test_append_only_tables_refuse_update_and_delete_even_with_the_backend_marker(
    migrated: str,  # noqa: F811
) -> None:
    async def body() -> None:
        engine = create_async_engine(migrated)
        failures: list[str] = []
        async with engine.connect() as conn:
            triggers = (
                await conn.execute(
                    text(
                        "SELECT DISTINCT c.relname, t.tgname FROM pg_trigger t "
                        "JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON "
                        "n.oid=c.relnamespace WHERE n.nspname='public' AND NOT t.tgisinternal"
                    )
                )
            ).all()
            tables = sorted(
                {table for table, name in triggers if any(m in name.lower() for m in MARKERS)}
            )
            assert len(tables) >= 9, tables
            rows = (await conn.execute(text(COLUMNS_SQL))).mappings().all()
            await conn.rollback()
            columns: dict[str, list[dict[str, Any]]] = {}
            for row in rows:
                columns.setdefault(row["table_name"], []).append(dict(row))
            for table in tables:
                insert = _insert_sql(table, columns[table], USER_A)
                if insert is None:
                    failures.append(f"{table}: unseedable")
                    continue
                first = columns[table][0]["column_name"]
                for marker in (False, True):
                    trans = await conn.begin()
                    try:
                        await conn.execute(text("SET LOCAL session_replication_role = replica"))
                        checks = (
                            (
                                await conn.execute(
                                    text(
                                        "SELECT conname FROM pg_constraint WHERE "
                                        "conrelid = CAST(:t AS regclass) AND contype = 'c'"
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
                        try:
                            await conn.execute(text(insert))
                        except DBAPIError as exc:
                            failures.append(f"{table}: seed failed {str(exc.orig)[:80]}")
                            break
                        await conn.execute(text("SET LOCAL session_replication_role = origin"))
                        if marker:
                            await conn.execute(
                                text("SELECT set_config('app.aasf_internal_write', 'on', true)")
                            )
                        for verb, sql in (
                            ("update", f'UPDATE public."{table}" SET "{first}" = "{first}"'),
                            ("delete", f'DELETE FROM public."{table}"'),
                        ):
                            savepoint = await conn.begin_nested()
                            try:
                                await conn.execute(text(sql))
                                failures.append(f"{table}: {verb} ALLOWED (marker={marker})")
                            except DBAPIError as exc:
                                message = str(exc.orig).lower()
                                if "permission denied" in message:
                                    failures.append(f"{table}: {verb} denied only by grants")
                            await savepoint.rollback()
                    finally:
                        await trans.rollback()
        await engine.dispose()
        assert not failures, failures

    asyncio.run(body())


def test_append_only_tables_have_a_truncate_guard(migrated: str) -> None:  # noqa: F811
    async def body() -> None:
        engine = create_async_engine(migrated)
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    text(
                        "SELECT c.relname, bool_or((t.tgtype & 32) <> 0) FROM pg_trigger t "
                        "JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON "
                        "n.oid=c.relnamespace WHERE n.nspname='public' AND NOT t.tgisinternal "
                        "AND (t.tgname ILIKE '%append%' OR t.tgname ILIKE '%immutab%' "
                        "OR t.tgname ILIKE '%no_update%' OR t.tgname ILIKE '%deny%') "
                        "GROUP BY c.relname"
                    )
                )
            ).all()
        await engine.dispose()
        assert len(rows) >= 9
        assert all(guarded for _, guarded in rows), [t for t, g in rows if not g]

    asyncio.run(body())
