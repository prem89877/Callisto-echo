# UMCS Prompt 5 — Review & Fix Report

## Execution status (honest)
- Environment had NO network and NO sqlalchemy/pytest/aiosqlite/alembic/ruff/mypy/PostgreSQL.
- Executed: `python -m compileall` (OK), `ast.parse` on every changed file (OK), static symbol diff vs `callisto-echo.zip`.
- NOT executed: pytest (any), ruff, mypy, alembic upgrade/downgrade, pgvector test. Nothing here is "tested/working".
- Run locally: `cd backend && pip install -r requirements-dev.txt && pytest -q`, then with
  `TEST_POSTGRES_URL` set (pgvector image) for `test_umcs_prompt5_postgres_pgvector.py` and `test_rls_postgres.py`.

## Fixes applied on top of the submitted Prompt 5
1. lifecycle.py (archive/restore/create_conflict/resolve_conflict): `_rebind_matching_embeddings` ran BEFORE the new
   `umcs_memory_versions` row existed -> FK `fk_umcs_embedding_memory_version` violation on PostgreSQL (hidden on SQLite,
   FKs off). Now: append version -> flush -> rebind.
2. Migration 0022: removed duplicate HNSW index (0018 already has `ix_umcs_embeddings_vector_hnsw`); `memory_records.embedding_status`
   backfill moved AFTER legacy cleanup and derived from the real embedding state, dangling pointers cleared; `umcs_uuidv7()` id
   default added for the 3 new tables; READY/STALE rule aligned with lifecycle (non-deleted statuses keep READY).
3. embedding_engine.py: `activate_embedding_migration` now rolls back fully if a memory is uncovered (no half-applied pointers);
   `rollback_embedding_migration` resets memories embedded in the migrated space after activation to PENDING (no false READY).
4. CI: `.github/workflows/ci.yml` postgres image -> `pgvector/pgvector:pg18`.
5. Restored 84 comment/blank-only hunks that the submission had stripped from Prompt 1-4 files (no functional change).
6. Tests: added FK-enforced lifecycle test and post-activation rollback test; migration test updated for the HNSW change.

## Verified present (static) — no Prompt 1-4 symbol removed
Only removals vs base: `put_embedding` route + `VectorSearch`/`finite_search_embedding` (client-vector path, required by B5),
`EmbeddingGenerator` Protocol (now deprecated alias of `CIMSEmbeddingPort`), test fake `generate` (replaced by `generate_embedding`).
Migration 0020 untouched. Prompt 4 tests untouched.

## Known open points
- `lifecycle.store_embedding` is kept as internal-only (no HTTP route); it screens content but takes a caller vector — not wired to any route.
- ARCHIVED/OUTDATED/CONFLICTED memories keep READY vectors (hard-excluded at retrieval by `m.status='ACTIVE'`); delete/expire remove all vectors.
- First direct write bootstraps the owner's active space from the model CIMS returns.
- CIMS provider API remains an external contract (see PROMPT5_CIMS_EMBEDDING_CONTRACT.md); 1536-dim only.
