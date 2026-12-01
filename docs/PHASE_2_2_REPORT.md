# Phase 2.2 — Database Foundation & Supabase PostgreSQL

## Status
Code and tests written. **Nothing was executed in the authoring environment**: no network
(dependencies could not be installed) and no PostgreSQL. Only `python -m compileall` passed.

| Check | Result |
|---|---|
| `pip install -r requirements-dev.txt` | _not run_ |
| `pytest` | _not run_ |
| `ruff check .` (run `ruff check . --fix` if import-order nits appear) | _not run_ |
| `alembic upgrade head` / `downgrade base` (on SQLite via tests) | _not run_ |
| Live Supabase connection | **not tested** (no credentials, no network) |
| Frontend typecheck/build | not applicable (no frontend files changed) |

## Architecture
`app/db/`: `base.py` (declarative base + naming convention), `engine.py` (async engine, pool,
timeouts, pooler handling), `session.py` (factory), `health.py` (connectivity check),
`models/` (registry, empty). Engine lives in `app.state`, created/disposed by the lifespan.
`migrations/` + `alembic.ini` read `DATABASE_URL` via application settings.

- `GET /api/v1/health` — liveness, unchanged, no DB access.
- `GET /api/v1/health/ready` — runs `SELECT 1`; 200 only on success, else 503
  (`unavailable` / `not_configured`).
- Safe error handling for SQLAlchemy errors (503/500, no SQL in responses; class name only in
  production logs). `DATABASE_URL` is a `SecretStr`; validation errors hide input.

## Environment variables
`DATABASE_URL`, `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_POOL_TIMEOUT`, `DB_ECHO`, plus
`DB_CONNECT_TIMEOUT` (added: bounds connection attempts and the readiness check).

## Dependencies added
`sqlalchemy[asyncio]`, `asyncpg`, `alembic`; dev: `aiosqlite` (isolated tests only, `APP_ENV=test`).

## Remaining issues / assumptions
- Transaction-pooler (port 6543) connect args and `ssl=require` behaviour with asyncpg are based
  on documented behaviour but unverified against a real Supabase project.
- Tests use SQLite files and an unreachable local port; no PostgreSQL-specific behaviour is tested.
- Raw `OSError` from the driver during a route's first query is not mapped (becomes a generic 500).
- Production now requires `DATABASE_URL` with `ssl=require`; Phase 2.1 production configs must add it.
