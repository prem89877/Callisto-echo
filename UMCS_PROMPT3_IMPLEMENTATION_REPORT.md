# CALLISTO ECHO — UMCS Prompt 3 Correction Pass Report

## Baseline finding
The supplied delta (`CALLISTO_ECHO_UMCS_PROMPT3_COMPLETE_REVIEWED_DELTA.zip`) was built on the OLD Prompt 2 and regressed it
(restore/ConflictDismiss/MemoryRead fields, version_number, content_sha256, sensitivity, trust_status, provenance, idempotency, RLS
constraints, 503 on POST /memories, a migration referencing non-existent columns). Everything was rebuilt on the corrected Prompt 2
files inside `callisto-echo.zip`. Public API diff (AST: functions, classes, constants, columns, routes) vs the Prompt 2 baseline: **0 removals**;
additions only (`source_trust`, `create_extracted_memory_with_embedding`, `find_active_duplicate_by_content`, `verify_extracted_memory`,
`MemoryEmbeddingInput`, `VALID_SOURCE_TRUSTS`, `EXTRACTION_KIND_TO_MEMORY_TYPE`, `SourceTrust`, `MemoryRead.content_hash/source_trust`).

## Files
Changed: `backend/app/db/models/user_data.py`, `backend/app/umcs/{models,schemas,repository,lifecycle}.py`, `backend/app/umcs/README.md`,
`backend/tests/{test_migrations,test_rls_postgres,test_umcs_foundation,test_umcs_prompt2_identity_versioning}.py`, `docs/umcs/UMCS_MANUAL_CHECKLIST.md`.
New: `backend/app/umcs/extraction.py`, `backend/app/umcs/PROMPT3_ADAPTER_CONTRACT.md`,
`backend/migrations/versions/20261211_0020_umcs_extraction_provenance.py`, `backend/tests/test_umcs_prompt3_extraction.py`,
this report, `FILES-CHANGED-UMCS-PROMPT3.txt`. `endpoints/umcs.py` is unchanged (Prompt 2 POST /memories keeps working; no dead 503 route).

## Final pipeline stage order
extraction -> eligibility -> provenance identification -> AISL screening (MemorySecurityGate.screen + injection_findings) -> ownership
verification -> provenance verification -> duplicate check -> conflict detection -> AASF authorization -> (conflict persistence | UUIDv7 allocation)
-> embedding generation (skipped for CONFIDENTIAL) -> atomic persistence via repository -> persistence verification -> SAVED.

## What was fixed
1. Provenance: `source_trust` column (NOT NULL DEFAULT 'UNVERIFIED', CHECK) + ORM/MemoryRead/_snapshot_memory/tombstone/content-change reset; `content_hash` stays a
   synonym of `content_sha256` (no second column); one `origin_type` vocabulary USER/WEB/EMAIL/SYSTEM for records and conflicts; `is_instruction_like` derived only
   from AISL output (local regex removed). Migration 0020 maps legacy values, replaces CHECKs, references only existing columns, 0019 naming pattern, downgrade maps back (lossy).
2. Persistence only through the UMCS repository (RLS marker, quota lock, idempotency, UUIDv7 collision retry, version, audit, safe refresh; memory + embedding in one transaction) and re-read verification.
3. Sensitivity: LOW->INTERNAL, PERSONAL->CONFIDENTIAL (no embedding), SECRET/UNKNOWN rejected.
4. AASF before any write (including conflict rows); six distinct statuses; AISL contract reused; `verify_ownership`/`verify_provenance` injected, missing ownership verifier fails closed;
   duplicate = hash AND exact content, ACTIVE, owner+tenant. New `memory_type` EVIDENCE for EXTERNAL_EVIDENCE (documented mapping).
5. Tests: migration head 0020 everywhere + offline PostgreSQL 0019:0020 / 0020:0019 assertions + SQLite data-mapping round-trip; ~30 pipeline.run() tests; RLS-marker spy test; PostgreSQL RLS test (skip unless TEST_POSTGRES_URL).

## Test results — HONEST STATUS
**No test, ruff or mypy was executed.** This sandbox has no pytest, SQLAlchemy, aiosqlite, alembic, FastAPI, ruff or mypy and no network (pip install impossible).
Only `python -m py_compile` on every changed file, an AST public-API diff, a crude unused-import scan and a >100-column scan were run (compile OK, 0 API removals).
Passed: 0 (not run). Failed: 0 (not run). Skipped: n/a. Everything below must be run in your environment: 
`pytest tests/test_umcs_foundation.py tests/test_umcs_prompt2_identity_versioning.py tests/test_umcs_prompt3_extraction.py tests/test_migrations.py tests/test_rls_postgres.py`, `ruff check`, `mypy app/umcs`.
Expect `test_rls_postgres.py` to skip without TEST_POSTGRES_URL and aiosqlite-based tests to skip/error without aiosqlite. Some pre-existing lines >100 columns remain in untouched code (ruff E501 may flag them).

## Remaining gaps
No production extractor, embedder, conflict detector or AASF callback; no live AISL/AASF/Supabase verification; migration 0020 not run on any database;
new tests (esp. the SQLite data-migration and AISL-example content tests) are unrun and may need small adjustments.
