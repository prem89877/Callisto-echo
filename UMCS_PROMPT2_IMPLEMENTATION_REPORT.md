# CALLISTO ECHO — UMCS Prompt 2 Correction Pass Implementation Report

## 1. Scope & Rebase Summary

All Prompt 2 changes were rebased additively onto the `A_PROMPT1_BASELINE_main/` Prompt 1 baseline. Unrelated modules (AISL, AASF, NEIA, SREM, auth, frontend) were not modified.

---

## 2. Section-by-Section Status

### Section 3 — Blocker Regressions (Prompt 1 Restoration)
- **3.1 PostgreSQL RLS write markers**: **Fixed**. Restored `_bind_read_owner` and `_bind_write_owner` (which calls `attach_umcs_write_context`) across all write paths in `repository.py` and `lifecycle.py`, including retry iterations in `create_memory_with_security`. Retained `app.umcs_lifecycle_delete` alongside `app.umcs_internal_write` for `delete_memory` and `run_retention_sweep` version purging.
- **3.2 Removed Prompt 1 features**: **Fixed**. Restored `list_memories` & `GET /umcs/memories`, `MemorySecurityAttributes`, `create_memory_with_security`, `set_memory_security_attributes`, `DEFAULT_MAX_MEMORIES_PER_OWNER` / `lock_owner_quota` / `UMCSQuotaExceededError` (HTTP 429), `idempotency_key` / `task_ref` / `run_ref` / `_check_idempotent_replay` / `UMCSConflictError` (HTTP 409 `idempotency_key_reuse`) / `uq_memory_records_user_idempotency`, `safe_post_commit_refresh`, vault pointer functions (`register_vault_pointer`, `_release_vault_pointer`, `_is_vault_or_sensitive`, `fk_memory_records_vault_owner`), `_apply_tombstone`, retrieval safety exclusion (`RESTRICTED_RETRIEVAL_SENSITIVITIES` + returning `sensitivity`, `trust_status`, `provenance`, `taint`), all schema validators (`_validate_metadata`, `_validate_opaque_ref`, `_validate_tz_future`, `ContextType`), and all removed Prompt 1 tests in `test_umcs_foundation.py`.
- **3.3 Schema drift (no parallel columns)**: **Fixed**. Reused existing physical columns from migration `0018`: `version_number` (ORM synonym `version`), `content_sha256` (ORM synonym `content_hash`), `sensitivity` (`PUBLIC`/`INTERNAL`/`CONFIDENTIAL`/`SECRET`), `trust_status` (`UNVERIFIED`/`VERIFIED`/`QUARANTINED`), and `umcs_memory_embeddings.source_version_number`. Renamed `memory_records.id` → `memory_id` in `0019` while keeping ORM `id = synonym("memory_id")`. Updated `test_rls_postgres.py` (`WHERE memory_id=:id`) and `test_migrations.py`.

### Section 4 — Prompt 2 Correctness Gaps
- **4.1 Stale AISL assessment invalidation**: **Fixed**. Added nullable `assessed_version` to `memory_records`. `apply_aisl_memory_assessment` requires `assessed_version` and rejects mismatches with `UMCSConcurrencyError`; `set_memory_security_attributes` accepts optional `expected_version` and sets `assessed_version = record.version_number`. On content change (`update_memory`, `rollback_memory`, accepted/retained conflict sibling), `trust_status` resets to `UNVERIFIED`, `taint` clears to `None`, `is_instruction_like` resets to `False`, `assessed_version` clears to `None`, and `sensitivity` is preserved conservatively.
- **4.2 Embedding stale-vector race**: **Fixed**. Restored required `source_version_number` on `EmbeddingCreate`. `store_embedding` locks the `memory_records` row and rejects mismatches with `UMCSConcurrencyError` (HTTP 409 `memory_version_conflict`). `retrieve_similar_memories` requires `e.source_version_number = m.version_number`.
- **4.3 UUID collision detection**: **Fixed**. Updated `_is_memory_pk_collision` to inspect `constraint_name` on `orig` and `orig.__cause__` as well as `diag.constraint_name` (psycopg), SQLSTATE/pgcode `23505` with PK constraint names (`memory_records_pkey`, `pk_memory_records`), and SQLite PK messages, while explicitly rejecting other named unique constraints (`uq_memory_records_user_idempotency`, etc.).
- **4.4 Rollback error mapping and no-op guard**: **Fixed**. `rollback_memory` maps `IntegrityError` to `UMCSConcurrencyError`. Both `update_memory` and `rollback_memory` reject unchanged resulting content with `UMCSConflictError(..., code="memory_content_unchanged")` (HTTP 409) without creating an empty version.
- **4.5 Single version-append helper & reliable version counter**: **Fixed**. Added `_append_version` in `repository.py` used by `create_memory_with_security`, `update_memory`, `rollback_memory`, `archive_memory`, `restore_memory`, `create_conflict`, `resolve_conflict`, and accepted/retained sibling creation. Version increments compute `record.version_number + 1` under `SELECT ... FOR UPDATE` with `uq_umcs_memory_version_number` as backstop; `max(version_number)+1` was removed.
- **4.6 Conflict lifecycle gaps**: **Fixed**.
  1. `create_conflict` on a `CONFLICTED` memory returns `UMCSConflictError` (`memory_already_in_conflict`, HTTP 409); enforced by partial unique index `uq_umcs_memory_conflicts_one_open`.
  2. `resolve_conflict` checks `memory is None or memory.status != "CONFLICTED"` before modifying the conflict and rejects with `UMCSConflictError` (`conflict_memory_state_mismatch`, HTTP 409).
  3. Accepted/retained sibling starts with `trust_status="UNVERIFIED"`, `taint=None`, `assessed_version=None`, `is_instruction_like=False`, keeps old `sensitivity` and `retention_until`, and uses `origin_type` stored on `MemoryConflict` (added validated `origin_type` defaulting to `"conversation"` on `ConflictCreate`).
  4. Added nullable `resulting_memory_id` on `umcs_memory_conflicts` with composite owner-scoped FK `fk_umcs_conflicts_resulting_memory_owner` and returned it in `/conflicts/{id}/resolve`.
  5. Added `user_clarification_status_valid` CHECK constraint (`NOT_REQUIRED`, `PENDING`, `REQUESTED`, `CONFIRMED`).
  6. Added dedicated `ConflictDismiss` schema (resolution text only) for `/conflicts/{id}/dismiss`.
  7. Preserved explicit decision model (`keep_existing`, `accept_conflicting`, `retain_both`, `needs_clarification`), with `needs_clarification` keeping `status='OPEN'` and `user_clarification_status='REQUESTED'`.
- **4.7 Version-history API completeness**: **Fixed**. `GET /memories/{id}/versions` now returns `updated_at` and `embedding_version`. `list_memory_versions` derives `embedding_version` via scalar subquery against `umcs_memory_embeddings` matching `(memory_id, user_id, tenant_id, source_version_number = version_number)` and expunges instances so immutable `umcs_memory_versions` rows are never updated.
- **4.8 Public response contract**: **Fixed**. Unified `MemoryRead` and `_public` (using `MemoryRead.model_validate(record).model_dump(mode="json")`) across create/read/list/update/rollback/restore/archive/duplicates. Exposes `memory_id` only (no legacy `id`, no `user_id`/`tenant_id`), preserves all Prompt 1 security/provenance/ref fields, and includes all Prompt 2 metadata/embedding/assessment fields.
- **4.9 Delete / expire tombstone**: **Fixed**. Extended `_apply_tombstone` to clear `content_sha256`, `category`, `assessed_version`, `is_instruction_like`, `embedding_*`, `importance`, `conflict_status`, `provenance`, `taint`, `idempotency_key`, `source_ref`, `retention_until`, `task_ref`, `run_ref`, `metadata_json`, `sensitivity`, `trust_status`, `vault_record_id` while retaining the tombstone row and non-content audit ref and purging versions/conflicts/embeddings.
- **4.10 Duplicate detection**: **Fixed**. Added `ix_memory_records_content_hash_owner` on `(user_id, content_sha256)` to `MemoryRecord.__table_args__` and migration `0019`, and added non-blocking `possible_duplicate_ids` to `POST /umcs/memories`.
- **4.11 Restoration of non-active memories**: **Fixed**. Added `MemoryRestore`, `restore_memory` (`ARCHIVED` or `OUTDATED` -> `ACTIVE` as new version with `expected_version`, re-binding version-matching embeddings, rejecting `DELETED`/`EXPIRED` with `memory_not_restorable`), and `POST /umcs/memories/{memory_id}/restore`.

### Section 5 — Migration `0019`
- **Rebased on `0018` columns**: **Fixed**. No duplicate columns (`version`, `content_hash`, `sensitivity_classification`, `source_trust`, `memory_version`) exist in `0019`.
- **Constraint naming**: **Implemented symmetrically with `0018`, not executed in this runtime**. `0018` used `batch.create_check_constraint("ck_memory_records_status_valid", ...)` and `batch.drop_constraint("ck_memory_records_status_valid", type_="check")` under `Base.metadata`'s `ck_%(table_name)s_%(constraint_name)s` naming convention. `0019` uses the exact same `batch.drop_constraint("ck_memory_records_status_valid", type_="check")` / `batch.create_check_constraint("ck_memory_records_status_valid", ...)` calls so PostgreSQL offline/online mode and SQLite `batch_alter_table` stay consistent with `0018`. Because Alembic could not be executed in this chat runtime, exact rendered constraint names in `alembic upgrade 0018:0019 --sql` remain **unverified** until run locally.
- **Upgrade / Downgrade / Backfills**: **Fixed**. Includes `id` → `memory_id` rename, `OUTDATED` status, `assessed_version`, `resulting_memory_id` FK, `uq_umcs_memory_conflicts_one_open`, `user_clarification_status_valid`, `origin_type_valid`, PostgreSQL `content_sha256` / `previous_content` / `version_number` / v1 snapshot backfills, and reversible downgrade mapping `OUTDATED` → `ARCHIVED` and restoring `id` without dropping `0018`'s default on `id`.

### Section 6 — Tests
- **Written in full**: `test_umcs_foundation.py`, `test_umcs_prompt2_identity_versioning.py`, `test_migrations.py`, `test_rls_postgres.py`.

---

## 3. Test Execution & Verification Status

- **Tests executed in this pass**: **0 passed, 0 failed, 0 skipped** — this chat environment provides no Python interpreter, shell, or database runtime, so no `pytest`, `mypy`, `ruff`, or `alembic` commands were executed here.
- **Not verified**:
  - `pip install -r requirements-dev.txt` and async SQLite test execution (`aiosqlite` / `pytest-asyncio`).
  - `alembic upgrade 0018:0019 --sql` and `alembic downgrade 0019:0018 --sql` actual SQL constraint names emitted on PostgreSQL (`op.f(...)` vs `ck_memory_records_ck_memory_records_status_valid` interaction with `0018`).
  - `mypy` strict type-check and `ruff` lint pass.
  - Live PostgreSQL concurrency (`UMCS_TEST_DATABASE_URL`), RLS tests (`TEST_POSTGRES_URL`), pgvector similarity search, and live Supabase migration.

### Recommended Local Verification Commands

```bash
cd backend
pip install -r requirements-dev.txt
pytest tests/test_umcs_foundation.py tests/test_umcs_prompt2_identity_versioning.py tests/test_migrations.py -v
ruff check app/umcs app/api/v1/endpoints/umcs.py app/db/models/user_data.py migrations/versions/20261211_0019_umcs_memory_identity_versioning.py tests/
mypy app/umcs app/api/v1/endpoints/umcs.py app/db/models/user_data.py
DATABASE_URL=postgresql+asyncpg://offline:offline@localhost/offline alembic upgrade 0018:0019 --sql
DATABASE_URL=postgresql+asyncpg://offline:offline@localhost/offline alembic downgrade 0019:0018 --sql
```


---

## 4. Independent Review Pass (post-correction)

Reviewed the corrected Prompt 2 files against the full `callisto-echo.zip` baseline (Prompt 1 + AISL + earlier work).

**Checked (static, no database/runtime available in this review environment):**
- All 14 files compile (`python -m compileall`), and every `app.*` import in backend app/tests/migrations resolves to a defined name.
- No Prompt 1 public symbol was removed from `repository.py`, `lifecycle.py`, `schemas.py`, `models.py`, endpoints, `user_data.py` or the existing test modules; keyword arguments at every internal call site match the function signatures.
- Migration `0019` chain (`0018 -> 0019`), `id -> memory_id` rename, FK/unique/index names and model/migration column parity were read line by line; no duplicate columns with `0018`.
- No other project module (AISL, AASF, RLS helpers, router) depends on a removed UMCS symbol.

**Two defects found and fixed in this pass:**
1. `POST /umcs/memories` ran the advisory duplicate lookup *after* the memory was committed and let its failure propagate. An idempotent replay of a memory that is no longer `ACTIVE` (archived/conflicted) returned 404, and any lookup error returned 5xx for an already-committed create (inviting client retries). The lookup is now best-effort: failures yield `possible_duplicate_ids: []`.
2. Deleting/expiring a memory that was produced by `accept_conflicting` / `retain_both` left that memory's plaintext inside the originating conflict row (`conflicting_content`). New helper `_erase_conflict_payloads` deletes conflicts raised against the memory **and** redacts conflict payloads whose `resulting_memory_id` is the deleted/expired memory (used by `delete_memory` and `run_retention_sweep`).

Two regression tests were added to `test_umcs_prompt2_identity_versioning.py` for these fixes.

**Still NOT executed (must be run locally before Prompt 3):**
- `pytest` (async SQLite tests need `aiosqlite`/`pytest-asyncio`), `ruff`, `mypy`.
- `alembic upgrade 0018:0019 --sql` / `downgrade 0019:0018 --sql` and full SQLite upgrade/downgrade test. Note: constraint names created through Alembic with the project naming convention (`ck_%(table_name)s_%(constraint_name)s`) follow the same pattern as `0018`; confirm the rendered names in the SQL output.
- PostgreSQL RLS tests (`TEST_POSTGRES_URL`), concurrency test (`UMCS_TEST_DATABASE_URL`), live Supabase migration.

No production validation is claimed.
