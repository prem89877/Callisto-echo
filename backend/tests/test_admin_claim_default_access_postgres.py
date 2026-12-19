"""A JWT that claims an admin role gets no default access to other users' rows (PostgreSQL).

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database (the public schema is
dropped). Every user-owned table gets a row for user A; a session whose JWT says ``admin`` (in
``role``, ``app_role`` and ``app_metadata``) must read, change and delete none of them. The owner's
own SELECT is the positive control. Local PostgreSQL only: not Supabase, not staging.
"""

import asyncio
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from tests.test_rls_postgres import USER_A
from tests.test_rls_user_isolation_sweep import (  # noqa: F401  (fixture)
    COLUMNS_SQL,
    URL,
    _insert_sql,
    migrated,
)

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

ADMIN = uuid.UUID("99999999-9999-4999-8999-999999999999")
CLAIMS = {
    "sub": str(ADMIN),
    "role": "admin",
    "app_role": "admin",
    "is_admin": True,
    "app_metadata": {"role": "admin", "roles": ["admin", "service_role"]},
}


async def _count(conn: AsyncConnection, sub: uuid.UUID, claims: dict | None, sql: str) -> int:
    savepoint = await conn.begin_nested()
    try:
        await conn.execute(text("SET LOCAL ROLE authenticated"))
        await conn.execute(
            text("SELECT set_config('request.jwt.claim.sub', :s, true)"), {"s": str(sub)}
        )
        if claims is not None:
            await conn.execute(
                text("SELECT set_config('request.jwt.claims', :c, true)"), {"c": json.dumps(claims)}
            )
        result = await conn.execute(text(sql))
        count = len(result.all()) if result.returns_rows else int(result.rowcount)
    except DBAPIError:
        count = 0  # denied by policy or grant
    await savepoint.rollback()
    return count


def test_admin_claim_reads_changes_and_deletes_nothing_of_another_user(migrated: str) -> None:  # noqa: F811
    async def body() -> None:
        engine = create_async_engine(migrated)
        leaks: list[str] = []
        controlled = 0
        async with engine.connect() as conn:
            rows = (await conn.execute(text(COLUMNS_SQL))).mappings().all()
            await conn.rollback()
            by_table: dict[str, list[dict[str, Any]]] = {}
            for row in rows:
                by_table.setdefault(row["table_name"], []).append(dict(row))
            owned = sorted(
                t for t, c in by_table.items() if any(x["column_name"] == "user_id" for x in c)
            )
            for table in owned:
                insert = _insert_sql(table, by_table[table], USER_A)
                if insert is None:
                    continue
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
                    seed = await conn.begin_nested()
                    try:
                        await conn.execute(text(insert))
                    except DBAPIError:
                        await seed.rollback()
                        continue
                    await seed.commit()
                    where = f"WHERE user_id = '{USER_A}'"
                    own = await _count(
                        conn, USER_A, None, f'SELECT 1 FROM public."{table}" {where}'
                    )
                    if own < 1:
                        continue  # no positive control for this table
                    controlled += 1
                    for sql in (
                        f'SELECT 1 FROM public."{table}" {where}',
                        f'UPDATE public."{table}" SET user_id = user_id {where}',
                        f'DELETE FROM public."{table}" {where}',
                    ):
                        if await _count(conn, ADMIN, CLAIMS, sql):
                            leaks.append(f"{table}: {sql.split()[0]}")
                finally:
                    await trans.rollback()
        await engine.dispose()
        assert controlled >= 30, controlled
        assert not leaks, leaks

    asyncio.run(body())
