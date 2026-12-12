# CALLISTO ECHO — UMCS Prompt 1/10 Implementation Report (Fix Round)

## Repository inspection

Inspected the supplied repository files including `app/db/rls.py`, `app/db/base.py`,
`app/db/models/user_data.py`, `app/core/config.py`, `app/security/data_protection.py`,
`app/umcs/*`, `app/api/v1/endpoints/umcs.py`, migrations `0002`, `0009`, `0018`,
`GREP_memory_records_usage.txt`, and tests (`test_user_data_isolation.py`, `test_migrations.py`,
`test_umcs_foundation.py`, `test_rls_postgres.py`).

## Prompt 1 fix-round code delivered

- **A1:** Added context-sensitive `tenant_id` ORM default (`str(user_id)`) on `MemoryRecord` keeping `NOT NULL`.
- **A2:** Guarded `REVOKE ALL ... FROM anon` with `IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon')` in migration `0018`.
- **A3:** Fixed `0018` `downgrade()` order (policies/defaults -> child tables -> indexes/constraints/FK/columns -> vault table -> `umcs_uuidv7()`), matched `ck_memory_records_*` constraint names, and preserved `0002` `memory_records` RLS state.
- **A4:** Rebuilt `public.umcs_uuidv7()` using core `gen_random_uuid()` with `SET search_path = pg_catalog`; removed `CREATE EXTENSION pgcrypto`.
- **A5:** Added `attach_umcs_write_context` (`app.umcs_internal_write`) in `app/db/rls.py`, RESTRICTIVE `INSERT`/`UPDATE`/`DELETE` write-marker policies on `memory_records` and all `umcs_*` tables, and applied the marker across all `repository.py` and `lifecycle.py` writes.
- **A6 & A7:** Added `version_number` on `memory_records` and `source_version_number` on `umcs_memory_embeddings`; `update_memory` and accepted `resolve_conflict` lock with `FOR UPDATE`, bump `version_number`, enforce optional `expected_version`, and purge stale embeddings; `store_embedding` rejects stale versions; retrieval SQL enforces `e.source_version_number = m.version_number`.
- **A8:** Updated `run_retention_sweep` to expire `ACTIVE`, `ARCHIVED`, and `CONFLICTED` memories.
- **A9:** Aligned `umcs_sensitive_vault_records` classification CHECK to `('CONFIDENTIAL','SECRET')`.
- **A10:** Added Prompt 8 contract columns (`content_sha256`, `sensitivity`, `trust_status`, `provenance`, `taint`, `idempotency_key` + partial unique index), idempotent create handling, server-only `MemorySecurityAttributes` / `set_memory_security_attributes`, and exposed these fields in `_public()`, `assemble_context()`, and vector search.
- **A11:** Added `vault_record_id` composite FK on `memory_records` and blocked `CONFIDENTIAL`/`SECRET`/vault-linked memories from `store_embedding`, vector search, and plaintext `assemble_context`.
- **A12:** Added validated `task_ref` (TOME) and `run_ref` (WORE) columns + indexes on `memory_records` and `umcs_conversation_context`.
- **B1–B6:** Added `GET /umcs/memories`, read-only `ARCHIVED` fetch by ID, `UMCSConflictError` (409) & `UMCSQuotaExceededError` (429), timezone/future/TTL/metadata/per-owner-cap/closed-`context_type` validations, full tombstone nulling, post-commit refresh snapshot fallback, and `SensitiveVaultRecord.deletion_status` (`ACTIVE`/`PENDING_DELETE`/`DELETED`) adapter-confirmed sweep lifecycle.

## Files changed

See `FILES-CHANGED-UMCS-PROMPT1-FIXES.txt`.

## Tests status (CODE-ONLY mode — not executed in this environment)

| Check | Status |
|---|---|
| `backend/tests/test_user_data_isolation.py` (A1) | Existing test unchanged; **NOT executed** in code-only chat environment |
| `backend/tests/test_migrations.py` (A2, A3 SQLite + PG offline upgrade/downgrade) | Updated; **written, NOT executed** |
| `backend/tests/test_umcs_foundation.py` (A6–A12, B1–B6) | Updated; **written, NOT executed** |
| `backend/tests/test_rls_postgres.py` (A4, A5 under `TEST_POSTGRES_URL`) | Updated; **written, NOT executed** |
| Full backend test suite | **NOT executed** (no terminal/runtime available in code-only environment) |

## Status

1. **Designed:** Prompt 1 fix-round contracts and boundaries are specified.
2. **Implemented (Code-Only; Local Test Execution Pending):** All code, migration, test, and documentation updates are written; local `pytest` execution must be run in the repository environment.
3. **Validated in Authorized Real-World Testing:** Not performed. No live database was accessed.

## Remaining unresolved contracts

- Connect AISL `MemorySecurityGate` for user-originated memory screening and classification.
- Connect AASF PDP for memory read/write authorization.
- Supply trusted owner/provenance verifier and authoritative tenant membership before shared-tenant operations.
- Inject managed-KMS `SensitiveVaultAdapter` before storing/retrieving sensitive bytes.
- Confirm production embedding model and dimension (`vector(1536)` currently configured).
- Arrange system-wide SREM/operations retention sweep invocation.
- Apply consolidated migrations only after Prompt 10/10 via Claude in Termux + Supabase MCP.

## Fix round 2 (applied after review of the AI Studio output)

| Item | Change | Status |
|---|---|---|
| R1 | Delete/expiry queue linked vault pointer as PENDING_DELETE; tombstone clears vault link, sensitivity, trust | Implemented, tests written, NOT executed |
| R2 | Sweep: commit expiry first, adapter calls outside lock transaction, per-object confirmation | Implemented, tests written, NOT executed |
| R3 | Idempotency key reuse with different request -> 409 `idempotency_key_reuse` | Implemented, tests written, NOT executed |
| R4 | CONFLICTED memories readable by id | Implemented, test written, NOT executed |
| R5 | `register_vault_pointer` service (no route, no KMS) | Implemented, test written, NOT executed |
| R6 | Per-owner advisory lock before quota counts (PostgreSQL only) | Implemented, no PostgreSQL test, NOT executed |

No test was executed in the authoring environment (SQLAlchemy/pytest unavailable). Static checks only:
Python AST parse and an undefined-name scan of the changed modules.
