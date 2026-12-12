# UMCS Prompt 7 — Implementation Report

## Date
2026-12-12

## Summary
Added a modular semantic/exact/filtered memory retrieval pipeline on PostgreSQL + pgvector with
explicit owner/tenant filters (RLS stays active), HNSW `ef_search` widening, similarity
thresholding, content-SHA256 dedup, bounded timeout and a disclosed (never silent) fallback.

## Files Created
1. `backend/app/umcs/retrieval.py` — retrieval orchestration
2. `backend/migrations/versions/20261212_0024_umcs_retrieval_indexes.py` — composite indexes
3. `backend/app/umcs/PROMPT7_RETRIEVAL_CONTRACT.md` — contract
4. `backend/tests/test_umcs_prompt7_retrieval.py` — unit tests
5. `UMCS_PROMPT7_IMPLEMENTATION_REPORT.md` — this report
6. `FILES-CHANGED-UMCS-PROMPT7.txt`

## Files Modified
1. `backend/app/umcs/schemas.py` — `RetrievalFiltersSchema`, extended `SemanticSearchRequest`, `RetrievalResultResponse`
2. `backend/app/core/config.py` — retrieval settings
3. `backend/app/api/v1/endpoints/umcs.py` — `/memories/search` uses the new pipeline
4. `backend/tests/test_migrations.py` — head 0023 -> 0024, new 0024 test
5. `backend/app/umcs/README.md`, 6. `backend/DEPLOYMENT.md`, 7. `.github/workflows/ci.yml`

## Pipeline
validation -> CIMS query embedding (existing) -> metadata filters -> owner/tenant-scoped
pgvector search -> threshold -> dedup -> ranking -> result with metrics.
Modes: semantic, exact (content equality on the query text), filtered (metadata + vector).

## Security
- Every query carries explicit `user_id`/`tenant_id` predicates and runs on the RLS-bound session; RLS is never bypassed.
- Excluded: vault-linked rows, CONFIDENTIAL/SECRET, QUARANTINED, expired, non-ACTIVE, non-READY embeddings, other embedding model/version.
- User-supplied `sensitivity_allow` is ANDed onto the fixed exclusions; it cannot re-enable restricted rows.
- AISL/AASF/CIMS ownership unchanged; no new authorization or classification engine.

## Bugs found in review and fixed
1. `fallback_used` was always False (computed after the fallback overwrote the result); now computed first.
2. Fallback never worked in the default iterative mode: `_iterative_scan` returned already-thresholded rows, so the fallback had nothing to return. It now returns unthresholded candidates.
3. Exact mode compared `content` to the vector literal and could never match; it now matches the query text (via `content_sha256` + equality) and needs no CIMS embedding.
4. `IN :tuple` is not expanded by `text()` on asyncpg; the sensitivity filter now uses one bind parameter per value. An empty `sensitivity_allow=[]` was silently widened to "no filter" in the endpoint; now preserved.
5. `ix_memory_records_content_exact` (btree on `content`, up to 20,000 chars) could make inserts fail with an index-row-size error; removed. Exact lookups reuse `ix_memory_records_content_hash_owner`.
6. The new `UMCS_RETRIEVAL_*` settings were never used; request fields are now optional and fall back to those settings.
7. After a timeout or DB error the session was left in a failed transaction; it is now rolled back.
8. `ef_search_used` reported `max_ef_search`; it now reports the value actually reached. Input validation now runs before the PostgreSQL dialect guard; `filtered` mode requires a filter.
Also: ORM `MemoryRecord` now declares the three 0024 indexes (ORM == migration); unused imports removed; endpoint typing fixed.

## Testing status
- `backend/tests/test_umcs_prompt7_retrieval.py`: 25 tests (validation, filters, dedup, threshold, ef widening, fallback disclosure, timeout, DB-unavailable, exact mode). They PASSED here only against stubbed SQLAlchemy/app modules (the real dependencies could not be installed). They have not been run in the real project test suite.
- Migration test for 0024 and the updated head assertions were NOT executed. `ruff` shows only pre-existing E501 findings; `mypy` was not run.
- No PostgreSQL/pgvector integration test exists for Prompt 7: cross-user/tenant isolation, RLS, ANN behaviour with filters, Vault exclusion and real timeouts are NOT verified. No performance was measured.

## Known limitations / open items
1. "Iterative scan" is application-level `ef_search` doubling; pgvector's native `hnsw.iterative_scan` (0.8.0+) is not used and the installed pgvector version is not validated.
2. With restrictive filters the HNSW scan can still return fewer than `limit` rows even at `max_ef_search`.
3. Fallback returns below-threshold candidates (`fallback_used=true`); callers must not treat them as relevant.
4. Reranking not implemented. Exact mode is content equality only; UID lookup stays on `GET /memories/{id}`.
5. Threshold/fallback are applied after dedup, so fewer than `limit` items may be returned without a wider re-scan.
