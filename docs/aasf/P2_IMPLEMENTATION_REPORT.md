# AASF Prompt 2/9 — User Data Isolation & Local Browser Security — Report

No production security certification is claimed. Read "Tests" before relying on anything below.

## Implemented modules
| Module | Purpose |
|---|---|
| `app/db/models/user_data.py` | 13 user-owned tables; composite FKs `(parent_id, user_id)` so children cannot reference another user's parent |
| `migrations/versions/20261207_0002_user_data_isolation.py` | Creates the tables; on PostgreSQL adds FK to `auth.users`, ENABLE + FORCE RLS, least-privilege grants, owner policies |
| `app/db/rls.py` | Runs every transaction of a user session as the `authenticated` DB role with the verified user id (so RLS applies even though the backend connection role may bypass it); re-applied after each commit |
| `app/api/deps.py` | `UserDbSessionDep` (RLS-bound session) and `SensitiveUserDep` (always re-checks the Supabase session) |
| `app/security/ownership.py` | `owned_select` / `get_owned`: every user-data read filters on `user_id` |
| `app/security/audit.py` | Sensitive-operation access log (same-transaction on success, separate transaction on denial) |
| `app/security/redaction.py` + `core/logging_config.py` | Redacts JWTs, bearer tokens, `sb_secret_` keys, URL passwords, `key=value` secrets, tracebacks in all console log output |
| `app/security/secrets_guard.py` + `core/config.py` | Config refuses a service-role / `sb_secret_` key as `SUPABASE_ANON_KEY` |
| `app/security/privileged.py` | Allow-list for elevated DB access: **empty**; the backend uses no service-role access |
| `app/security/forbidden_fields.py` | Detects/strips cookie, storage, password, OTP… keys (used on audit details) |
| `app/security/local_browser_policy.py` | Profile lifecycle, re-auth reasons, domain normalisation (A1) |
| `app/api/v1/endpoints/browser_profiles.py`, `schemas/browser_profiles.py` | Browser-profile metadata API (A1) |
| `docs/aasf/P2_LOCAL_BROWSER_SECURITY_SPEC.md` | Client-side A1 specification (not implemented: no Native Browser exists) |

## New files
`backend/app/security/{__init__,redaction,forbidden_fields,secrets_guard,privileged,local_browser_policy,ownership,audit}.py`, `backend/app/db/rls.py`, `backend/app/db/models/user_data.py`, `backend/app/schemas/browser_profiles.py`, `backend/app/api/v1/endpoints/browser_profiles.py`, the 0002 migration, tests `test_security_redaction`, `test_security_guards`, `test_local_browser_policy`, `test_user_data_isolation`, `test_browser_profiles_api`, `test_migration_user_data`, `test_rls_postgres`, `test_config_service_role`, `test_no_service_role_in_frontend`, and the two docs above.

## Modified files
`backend/app/api/deps.py`, `api/v1/router.py`, `main.py` (OpenAPI tag), `core/config.py` (service-role guard), `core/logging_config.py` (redaction filter), `db/models/__init__.py`, `tests/test_migrations.py` (head is now `0002`), `tests/conftest.py` (`audit` logger added to `captured_logs`).

## Database migration
`0002` (revises `0001`). Only adds tables; existing data untouched. PostgreSQL part requires Supabase (`auth.uid()`, `authenticated`, `auth.users`) and aborts with a clear error otherwise. Downgrade drops the 13 tables.

## RLS policies (PostgreSQL)
Every table: RLS enabled and forced; `REVOKE ALL` from PUBLIC, `authenticated`, `anon`; then grants below; policies compare `user_id = (SELECT auth.uid())` (USING and/or WITH CHECK).

| Table(s) | Granted to `authenticated` |
|---|---|
| chat_conversations, chat_messages, tasks, task_checkpoints, browser_profiles, connected_accounts, memory_records, sensitive_documents | SELECT, INSERT, UPDATE, DELETE (own rows) |
| profiles, user_preferences, booking_orders | SELECT, INSERT, UPDATE (own rows) |
| payment_records | SELECT, INSERT, UPDATE (no DELETE: history retained) |
| audit_logs | SELECT, INSERT only (append-only) |

## Security improvements
- Database-enforced isolation (RLS) plus application ownership filters (two independent layers).
- No service-role usage; config rejects a service-role key; frontend scan test.
- Sensitive routes re-verify the Supabase session regardless of `AUTH_VERIFY_SESSION_REMOTE` (addresses R2 from the Prompt 1 review).
- Secret redaction on all console logging; audit details stripped of secret-like keys.
- Server cannot receive browser secrets (`extra=forbid`, no secret columns).
- Foreign and missing records both return 404.

## Tests
**Environment:** no network, so FastAPI, SQLAlchemy, Pydantic, Alembic, aiosqlite, pytest and PostgreSQL could not be installed or run.

| What | Result |
|---|---|
| `python -m compileall -q app migrations tests` | PASS |
| Pure-Python tests (`test_security_redaction`, `test_security_guards`, `test_local_browser_policy`, `test_no_service_role_in_frontend`): 50 cases | **50 passed**, but run with a small stand-in for `pytest` (supports `raises`/`parametrize` only), not real pytest |
| Line-length scan (100) on files I wrote/changed | clean |
| `test_user_data_isolation`, `test_browser_profiles_api`, `test_migration_user_data`, `test_config_service_role`, updated `test_migrations` | **WRITTEN, NOT RUN** |
| `test_rls_postgres` (real RLS, role switching, append-only audit) | **WRITTEN, NOT RUN**; skips unless `TEST_POSTGRES_URL` is set |
| Existing backend suite, Ruff, mypy | **NOT RUN** |

Your 12 requested test areas: items 1–6 and 10–11 are covered by written-but-unrun tests (profile/chat/memory/payment/task/browser-profile isolation, session deletion, profile isolation); 7 (unauthorized API) by `test_unauthenticated_requests_are_rejected`; 8 (RLS) only by `test_rls_postgres`; 9 (service-role) by the config/privileged/frontend tests; 12 (log leakage) by the redaction tests (run) and `test_tokens_never_appear_in_logs` (not run).

Run: `cd backend && pip install -r requirements-dev.txt && pytest -q` and, for RLS, `TEST_POSTGRES_URL=postgresql+asyncpg://… pytest tests/test_rls_postgres.py` on a throw-away database (it DROPs the `public` and `auth` schemas).

## Remaining limitations
- Unrun code: expect to fix small errors on first real run.
- No chat/memory/payment/task API routes exist yet, so those areas are isolated and tested at the data layer, not through HTTP.
- RLS role switching assumes the backend DB role may `SET ROLE authenticated` (true for Supabase's `postgres`); verify on your project. If your connection role has BYPASSRLS, the role switch is what makes RLS apply.
- SQLite tests cannot test RLS; only PostgreSQL does.
- `memory_records` and `sensitive_documents` are minimal ownership anchors; UMCS (absent) should define the real vault boundary. Encryption of their content is not implemented here.
- Local-client protections (OS keystore, profile encryption, wipe) are specified, not implemented.
- `confirm-login` is client-asserted. No rate limiting. Unauthenticated attempts are only in process logs, not `audit_logs`.
- Sensitive routes add one Supabase network call each.
- Frontend still does not call the backend.
- Package-lock/`marked` problem from the 11.6 report is unchanged.

Waiting for Prompt 3.
