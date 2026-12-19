# CALLISTO ECHO — UMCS Manual Implementation Checklist

## 4-PART TEST PLAN (Termux + Supabase, 12 December 2026)

- **Part 1 — Setup, tests, migrations:** FINAL TEST GATE + Migration execution gate (this section is DONE only where ticked below).
- **Part 2 — Supabase DB security (Prompt 4):** RLS, write-marker denial as `authenticated`, Vault audit grants, `tenant_id` backfill, pgvector query, service-role check.
- **Part 3 — Prompt 1, fix round 2, Prompt 3:** lifecycle delete/tombstones, 0020 origin mapping, embedding dim 1536, advisory lock.
- **Part 4 — Prompt 8 + two-user tests:** context assembly API, token budget, model registry, A/B user isolation. External-owner items (KMS, AASF, AISL, SREM) cannot be tested from Termux/Supabase.


## PART 1 + PART 2 STATUS SUMMARY (12 December 2026)

### DONE
- Part 1: full pytest run, ruff, mypy, offline SQL review; staging Supabase migrated `0017` -> `0024 (head)` from Termux (no Supabase connector); DB objects verified (pgvector 0.8.2, vector(1536), HNSW index, RLS + FORCE RLS, uuidv7 search_path, 28 marker policies, vault audit grants, anon grants).
- Part 1 code fixes: `embedding_engine.py` (datetime, rollback/expired rows), retention / embedding / extraction tests.
- Part 2: cross-user RLS (users A/B, PostgREST), write-marker denial on 5 tables, vault audit UPDATE/DELETE/TRUNCATE denied, tenant_id checks, lifecycle-delete marker, classification CHECK, pgvector owner-filtered query, 768-dim rejection. Test rows cleaned up.
- Owner decisions implemented: relaxed_order iterative scan, text-embedding-3-small/1536, SENSITIVE -> CONFIDENTIAL, Vault DISABLED, explicit verified recipient mapping (unmapped = DENY).
- Lint/type gate: ruff 0 errors, mypy 0 errors. Latest full suite: 1419 passed, 3 failed, 26 errors.

### REMAINING - PART 1
- [x] 26 test errors: need PostgreSQL with pgvector (RLS postgres 11, AISL postgres 13, pgvector 2). Do NOT run `test_rls_postgres.py` against Supabase (it drops `public`/`auth`). **[13 Dec: verified, all pass on local pgvector]**
- [x] `test_concurrent_updates_allow_only_one_writer_on_postgres` (UMCS prompt 2): needs pgvector PostgreSQL. **[13 Dec: verified]**
- [x] 2 AISL tests (not UMCS): `test_hmac_authenticated_worker_telemetry...` (Termux temp path too long for AF_UNIX; passes with `--basetemp=$HOME/pt`), `test_padding_with_bounded_gap_rules_stays_fast` (timing, passes alone). **[13 Dec: timing test passed in full run; hmac test passes with --basetemp=$HOME/pt. 13 Dec re-run: hmac test also passes without `--basetemp`]**
- [x] Tick "full `pytest -ra` green" only after the items above pass on a pgvector PostgreSQL. **[13 Dec: verified, `python3 -m pytest -q -p no:cacheprovider` on local PostgreSQL: 1450 passed, 0 failed, 0 errors in 460.94s (log `~/full_run2.log`). An earlier run (`~/full_run.log`: 1 failed, 26 errors) was made while PostgreSQL was not listening on 127.0.0.1:5432; every error was `ConnectionRefusedError`]**
- Skipped by owner: database backup (free plan).

### REMAINING - PART 2
- [x] HNSW + owner filter at realistic data size (planner used the `user_id` index on test data; `relaxed_order` setting itself is accepted by Supabase). **[13 Dec: verified locally on synthetic data, HNSW path forced]**
- [ ] Real embedding model dimension (no CIMS adapter wired yet; only the DB 1536 limit is verified).
- [x] `ALLOWED_PRIVILEGED_OPERATIONS` / `privileged_operation_denied` log check (not run). **[13 Dec: verified]**
- [x] Service-role checklist item and classification item: code tests pass, boxes not yet ticked. **[13 Dec: both ticked]**
- [ ] External owners (cannot be tested from Termux/Supabase): KMS / object store (Vault stays DISABLED), AASF, AISL, SREM, platform owner's real recipient mapping entries.

### NOT STARTED
- (13 Dec) Part 3 and Part 4 have been started: see "Part 3 + Part 4 local tests" at the end of this file. Gemini limits vs Google docs and all external-owner items are still open.

### PART 1 EVIDENCE (12 December 2026, local Termux, `~/callisto-umcs/backend`, p14 venv, local PostgreSQL 18 throw-away)

- Full suite `pytest -ra` (with `TEST_POSTGRES_URL` -> local `rls_test`, `UMCS_TEST_DATABASE_URL` -> local `umcs_conc`): **1405 passed, 11 failed, 26 errors** (460 s). NOT green.
- 26 errors = `CREATE EXTENSION vector` not available on Termux PostgreSQL (`test_rls_postgres.py` 11, `test_aisl_postgres_integration.py` 13, `test_umcs_prompt5_postgres_pgvector.py` 2). Environment limit; these must run against a Postgres with pgvector, never against Supabase (RLS test drops `public`/`auth`).
- 10 UMCS failures reproduce on re-run: prompt3 extraction 2 (`REJECTED invalid_memory_payload` for WEB evidence; verified-provenance memory_id None); prompt5 embedding 4 (naive vs aware datetime in `embedding_engine.py:113,1446` on SQLite; `embedding_duplicate_conflict`); prompt6 retention 3 (SQLite CHECK `ck_umcs_conversation_context_expiry_after_create` violated by test setting `expires_at = now - 1s`); prompt2 concurrency 1 (PostgreSQL, needs vector type). 1 AISL failure (`test_aisl_prompt10_execution_isolation`) is outside UMCS.
- Passing subset: `test_migrations`, `test_umcs_foundation`, `test_umcs_prompt4_vault_security`, `test_umcs_prompt4_boundaries`, `test_no_service_role_in_frontend`, `test_config_service_role`: 77 passed.
- `ruff check .`: 1079 errors (E501 793, I001 109 ...), UMCS-only files 182. NOT clean at that time; fixed later: 0 errors.
- `mypy app/umcs`: 109 errors in 22 files (24 in `app/umcs`, rest follow imports into AISL). NOT clean at that time; fixed later: 0 errors.
- Offline SQL generated and reviewed for `0019:0020`, `0020:0021` and both downgrades: no DROP TABLE/TRUNCATE/DELETE; only the replaced origin CHECK constraints are dropped; 0021 has RLS + FORCE RLS, `authenticated` SELECT/INSERT only, restrictive `app.umcs_internal_write` policy.
- **PART 1 UPDATE (final re-run, 12 December 2026):** full suite **1413 passed, 3 failed, 26 errors** (651 s). UMCS fixes made in code: `embedding_engine.py` (naive/aware datetime via `_as_utc`; migration batch loop reloads items after rollback; `refresh()` before returning rows after rollback), tests `test_umcs_prompt6_retention.py` (backdate `created_at` so CHECK holds), `test_umcs_prompt5_embedding_engine.py` (monkeypatch only on caller session), `test_umcs_prompt3_extraction.py` (opaque `source_ref`, schema rejects URLs on purpose). Remaining: 1 UMCS (`test_concurrent_updates_allow_only_one_writer_on_postgres`, needs pgvector Postgres), 2 AISL (`test_hmac_authenticated_worker_telemetry...`, `test_padding_with_bounded_gap_rules_stays_fast` timing), 26 errors = no pgvector on Termux PostgreSQL.
- **PART 1 MIGRATION GATE (12 December 2026, project ref `hjxlhzrkcnkpkkgdmsvz`, confirmed by owner):** no backup (free plan, owner decision). Staging was at `0017`; `alembic upgrade head` from Termux applied `0018`-`0024`; `alembic current` = `0024 (head)`. Verified via psql: `vector 0.8.2`; `vector(1536)` + HNSW index on `umcs_memory_embeddings`; RLS + FORCE RLS on all 12 UMCS/memory tables (only `alembic_version` has RLS off); `umcs_uuidv7` has `search_path=pg_catalog`; 28 `umcs_internal_write` policies + 1 `umcs_lifecycle_delete` policy; `authenticated` has only INSERT/SELECT on `umcs_sensitive_vault_audit`; `anon` has 0 grants on UMCS tables. Not yet done (Part 2): cross-user RLS and marker-denial as `authenticated`, pgvector similarity query, `tenant_id` backfill check.
- (superseded by the update above) - **PART 2 EVIDENCE (12 December 2026, staging project `hjxlhzrkcnkpkkgdmsvz`, test users A/B from `CODE_REMEDIATION_ROUND1_REPORT.md`, owner-authorized, Termux only, no Supabase connector):**
  - PostgREST with real user JWT (A), seeded A/B rows (tag `UMCS-P2-TEST`, all deleted afterwards): SELECT on memory, vault records, vault audit, classification, context returns only A rows (5/5). PATCH/DELETE on B rows: 0 rows affected or 403 (5/5). PATCH/DELETE on A's own rows without backend marker: 0 rows or 403 (5/5). INSERT as A (own and as B) denied 403/400 on all 5 tables, incl. `data_classification_records` ("sensitive verification writes require trusted backend").
  - SQL as `authenticated` (rolled-back tx): vault audit UPDATE/DELETE/TRUNCATE -> 42501; INSERT without `app.umcs_internal_write` -> 42501; INSERT with marker and own tenant allowed (control); `tenant_id` != user UUID denied on audit and memory; inserting as B denied; UPDATE/DELETE of B's memory = 0 rows even with marker.
  - `umcs_memory_versions` DELETE: 0 rows without marker, 0 rows with only `internal_write`, 1 row with `app.umcs_lifecycle_delete` (control).
  - Classification: CHECK allows only PUBLIC/INTERNAL/CONFIDENTIAL/SECRET; `EXTRA-SENSITIVE` and `SENSITIVE` rejected (23514). `data_classification_records.tenant_id <> user_id`: 0 rows.
  - pgvector (rolled back, 30 A + 60 B vectors): owner-filtered cosine top-10 returned 10 rows, 0 foreign; RLS-only query 10 rows, 0 foreign; A sees 30 embeddings; 768-dim insert denied. EXPLAIN shows the planner used `ix_umcs_memory_embeddings_user_id` + exact sort, NOT `ix_umcs_embeddings_vector_hnsw`; so HNSW + owner-filter row count is NOT verified (ANN-owner decision on iterative scan stays open). Only 1536 dimension verified at DB level; the deployed embedding model's real dimension is not tested here.
  - Not done in Part 2: `ALLOWED_PRIVILEGED_OPERATIONS` / `privileged_operation_denied` log check, EXTRA-SENSITIVE -> SECRET mapping in code, Vault adapter/AASF/KMS/notification items (external owners).
- (superseded) - **OWNER DECISIONS IMPLEMENTED (12 December 2026):**
  1. `hnsw.iterative_scan = relaxed_order` is set (`SET LOCAL`) on every iterative retrieval pass (`app/umcs/retrieval.py`). Accepted by Supabase pgvector 0.8.2; planner still chose the `user_id` index on test-size data, so a large-data HNSW run is still outstanding.
  2. Embedding model `text-embedding-3-small`, 1536 dimensions (`umcs_embedding_model`, `umcs_embedding_dimensions` locked to 1536 in `Settings`; DB CHECK already enforces 1536). A real CIMS adapter is still not wired.
  3. Legacy `SENSITIVE` -> `CONFIDENTIAL` in `LEGACY_CLASSIFICATION_MAP` (never SECRET; explicit `semantic_legacy_level` still wins). Tests updated.
  4. Sensitive Vault DISABLED: `umcs_vault_enabled=False` default, every vault operation raises `vault_disabled` until the composition root enables it; enabling requires a KMS/object-store adapter, which does not exist yet.
  5. Notification recipients: `ExplicitRecipientMappingResolver` (verified entries only, duplicates/tenant!=user rejected, anything unmapped = DENY). The real mapping entries must still be supplied by the platform owner.
  6. Lint/type gate: `ruff check .` = All checks passed (was 1079 errors); `mypy` = Success, 0 errors in 176 files (was 109/149). Applied-migration files only got a `E501` per-file ignore (kept byte-stable). Real bugs fixed on the way: `asyncio.SubprocessError` (does not exist) -> `subprocess.SubprocessError` in `execution_isolation.py`; expired ORM rows returned after rollback in `embedding_engine.py`.
- **FINAL RE-RUN AFTER DECISIONS + LINT/MYPY:** 1419 passed, 3 failed, 26 errors (no new failures). Failures: UMCS concurrency test (needs pgvector Postgres), 2 AISL environment issues (Termux temp path too long for AF_UNIX; a timing test that passes alone). 26 errors = no pgvector locally.
- (superseded) - Supabase migration gate (`0010`-`0024`): NOT run yet. Staging is at `0009`. Waiting for owner: backup/recovery point and project-ref confirmation.

## Part 1 + 2 leftover local tests — 13 December 2026 (Termux, local throw-away PostgreSQL only)

### HNSW + owner filter
DB `p12_hnsw`, head 0024, 10,000 synthetic clustered vectors (1536 dim), owners A 100 (1%) / B 4900 / C 5000. App `retrieve_memories`, `authenticated` + RLS, `relaxed_order`, ef_search 40, limit 10, 30 queries per owner. All runs: 10 rows, 0 foreign, recall@10 = 1.000 vs exact.

| Run | p50/p95 ms A | B | C | HNSW used? |
|---|---|---|---|---|
| Planner default | 30/38 | 342/361 | 599/660 | NO (btree + exact sort) |
| FORCED `enable_sort=off` | 169/208 | 40/52 | 47/52 | YES (EXPLAIN ANALYZE) |

- Extended statistics experiment on (user_id, tenant_id), dropped afterwards: planner still did not use HNSW.
- Open (ANN owner): planner skips HNSW at this size although it is faster for large owners. No code or migration change. Recheck on production-like data and hardware.

### Final gates
- `pytest -ra`: 1448 passed, 2 failed, 0 skipped (earlier 13 Dec run). Separately passed: AISL roundtrip (`python3 -m pytest`), AISL hmac telemetry (`--basetemp=$HOME/pt`).
- **Latest full run (13 Dec, PostgreSQL running): 1450 passed, 0 failed, 0 errors, 5 warnings, 460.94s.** The 5 warnings are SQLAlchemy `SAWarning` (identity-key conflict in `test_duplicate_uuid_is_not_overwritten_and_retry_and_exhaustion`).
- `ruff check .` clean; `mypy app` clean (176 files).
- `ruff format --check`: `app` + `tests` clean; on `.` 21 files differ (old migrations + `otp_test.py`), left unchanged; CI does not run format check.

### Still pending
- Real embedding model dimension, deployed log check, external owners (KMS, AASF, AISL, SREM, recipient mapping).

## FINAL TEST GATE — run ALL tests only after all 10 architecture prompts are complete

Do not treat any test run before Prompt 10/10 as final. After Prompt 10/10:

- [x] (Part 1: deps present in p14 venv, system ruff 0.15.19) Install `backend/requirements-dev.txt` (needs `aiosqlite`, `pytest-asyncio`, `pytest`, `ruff`, `mypy`).
- [x] (Part 1 re-run: 1413 passed, 3 failed, 26 errors — see PART 1 UPDATE) `cd backend && pytest -ra` (full suite) — record passed/failed/skipped exactly; investigate every skip. **[13 Dec: 1450 passed, 0 failed, 0 errors in one command (`python3 -m pytest`, local PostgreSQL running). Earlier 13 Dec run was 1448 passed, 2 failed. Skip count not re-checked in the 1450 run (the log was run with `-q`, not `-ra`); re-run with `-ra` if the skip count must be recorded]**
- [x] UMCS set: `pytest tests/test_umcs_foundation.py tests/test_umcs_prompt2_identity_versioning.py tests/test_umcs_prompt3_extraction.py tests/test_umcs_prompt4_vault_security.py tests/test_umcs_prompt4_boundaries.py tests/test_migrations.py tests/test_rls_postgres.py` **[13 Dec: verified, all listed files passed in full run 1448 passed, 2 failed, 0 skipped (both failures are AISL)]**
- [x] Migrations: head must be `0021` (or later prompts' head); SQLite upgrade/downgrade/idempotency + `test_0020_maps_legacy_origin_values_and_round_trips` pass. **[13 Dec: verified, head 0024, test_migrations passed]**
- [x] With `TEST_POSTGRES_URL` set to a THROW-AWAY PostgreSQL: `pytest tests/test_rls_postgres.py` (includes `test_umcs_extraction_pipeline_uses_rls_write_marker_and_isolates_owner`); also `UMCS_TEST_DATABASE_URL` concurrency tests in `test_umcs_foundation.py`. **[13 Dec: verified on local PostgreSQL 18.2 + pgvector 0.8.2]**
- [x] (ruff clean, mypy 0 errors on whole app, 12 Dec 2026) `ruff check .` and `mypy app/umcs` (and `mypy app`) clean.
- [x] (Part 1: all 4 generated, reviewed, no destructive table ops) Offline PostgreSQL SQL for 0019:0020, 0020:0021 and their downgrades reviewed (`alembic upgrade 0020:0021 --sql`).
- [ ] Run the consolidated Supabase migration gate below, then repeat the RLS tests against the real project's authenticated role.

## Prompt 4 manual validation (Sensitive Vault & Database Security)

- [ ] Inject a real managed-KMS/encrypted-object-store `SensitiveVaultAdapter` (envelope encryption, key rotation, TLS, owner scoping, object + key destruction). None exists; all Vault operations fail closed until it is injected. Verify provider-side encryption at rest and crypto-erasure yourself - this code does not prove it.
- [ ] Inject the real AASF `AASFVaultAuthorizer` (`authorize_vault_access`) in the composition root. UMCS never self-authorizes. Verify PERMIT, DENY, timeout and error all end in a denied Vault operation + a `DENIED` audit row.
- [ ] Vault store: confirm it needs explicit user confirmation + consent reference + future retention + AASF permit; a Vault object must not make data eligible for permanent memory by itself.
- [ ] Vault retrieve: confirm purposes `llm_context` / semantic search are refused; only `user_view`, `security_operation`, `compliance_export` work; decrypted bytes never enter prompts, logs, embeddings or vector search.
- [ ] Vault delete + retention: PENDING_DELETE -> adapter erase -> DELETED; failed adapter delete stays PENDING_DELETE and is retried by `run_retention_sweep`; every outcome has a `umcs_sensitive_vault_audit` row.
- [ ] Authentication secrets (website passwords, UPI PIN, CVV/CVC, similar) are rejected by ordinary memory, context, conflict and Vault writes (422 via API). Spot-check false positives on normal text.
- [x] (Part 2: verified on staging Supabase, not a disposable copy; owner accepted) Migration 0021 on a disposable Supabase/PostgreSQL copy first: `umcs_sensitive_vault_audit` has RLS + FORCE RLS, `authenticated` has only SELECT/INSERT, UPDATE/DELETE/TRUNCATE denied, inserts without `app.umcs_internal_write` denied; `data_classification_records.tenant_id` backfilled and restrictive policy active.
- [x] (Part 2: PostgREST + SQL as authenticated, users A/B) RLS (authenticated role, not postgres/service-role): user A cannot SELECT/INSERT/UPDATE/DELETE user B's memory, context, Vault pointer, Vault audit or classification rows; tenant_id != user UUID is rejected.
- [x] Service role: confirm no service-role/secret key is in frontend bundles, client responses, app logs or the repo (`test_no_service_role_in_frontend.py`, `test_config_service_role.py`); the privileged allow-list `ALLOWED_PRIVILEGED_OPERATIONS` stays empty unless a reviewed change adds an entry; denied attempts appear in logs as `privileged_operation_denied`. **[13 Dec: verified locally: repo 577 files (only 2 fake test fixtures), fresh frontend build 92 files 0 hits, 8 home logs 0 hits, local API responses/logs (health, root, 401, 404) 0 hits, allow-list empty, denied log seen. Deployed logs not checked; require_privileged_operation has no app callers yet]**
- [x] (Part 2: DB CHECK verified, code mapping not tested) Classification: only PUBLIC/INTERNAL/CONFIDENTIAL/SECRET exist; EXTRA-SENSITIVE -> SECRET. Legacy `SENSITIVE` maps to CONFIDENTIAL (owner decision, 12 Dec 2026; implemented and tested); never map it to SECRET by guess. **[13 Dec: verified, app/security/data_protection.py maps EXTRA-SENSITIVE/EXTRA_SENSITIVE -> SECRET, SENSITIVE -> CONFIDENTIAL; tests passed; no code change]**
- [ ] Unclassified memories (sensitivity NULL, created via the plain user API) are still eligible for LLM context. Wire AISL classification into that path before production (known remaining risk).
- [ ] Notification recipient isolation (NR-M08): platform owner approved an explicit, verified mapping (12 Dec 2026) and `ExplicitRecipientMappingResolver` is implemented (unmapped = DENY); the real mapping entries must still be supplied by the platform owner; SREM must authenticate the producer and validate source-to-recipient mapping itself. Missing/ambiguous mapping must deny.
- [ ] Do not claim RLS replaces AASF authorization, and do not claim the logical Vault alone satisfies legal/compliance requirements.

## Prompt 3 manual validation

- [ ] Wire production adapters (extractor, embedding generator, conflict detector, AASF callback, `verify_ownership`, optional AISL `verify_provenance`) in the composition root; none exist yet.
- [ ] Verify live AISL `MemorySecurityGate`/`injection_findings` + AASF PDP decisions (PERMIT, REQUIRE_*, REJECT, timeout) end to end.
- [x] Verify migration 0020 on a copy of real data: legacy origin values mapped (user_input/conversation->USER, document/external_reference->WEB, system_import->SYSTEM), `source_trust` default UNVERIFIED, downgrade is lossy (WEB/EMAIL -> external_reference). **[13 Dec 2026: CLOSED as not applicable. Owner confirmed there is no user data yet, so no real data copy exists. Verified on synthetic rows only (0019 -> 0020 -> downgrade -> upgrade, origin mapping and source_trust default checked). Re-run on a pg_dump copy before the first real user data exists.]**
- [x] Confirm CONFIDENTIAL (AISL PERSONAL) memories are saved without embedding and never appear in vector search/context. **[13 Dec: verified on local PostgreSQL with RLS (authenticated role): CONFIDENTIAL and SECRET memories get no embedding row, CIMS is never called for them, they are absent from vector search results and from the context bundle. Test script `~/t/pg_e2e_34.py`]**
- [ ] Confirm the embedding model dimension is 1536 (decided: `text-embedding-3-small`, 1536; CIMS adapter not wired yet). **[13 Dec: code and tests accept only 1536 (`SUPPORTED_DIMENSIONS`); the real model dimension is still not checked because no CIMS adapter is wired]**
- [ ] Confirm `consent_confirmed` / `instruction_confirmed` flags originate from a real user confirmation flow, not model output.

## Migration execution gate — after all 10 architecture prompts

- [ ] Complete implementation work for **all UMCS architecture prompts (Prompt 1/10 through Prompt 10/10)** before beginning the consolidated database migration run.
- [x] (Part 1: done via Termux alembic + psql, no Supabase connector, per owner) After Prompt 10/10 implementation is complete, use **Claude in Termux with the configured Supabase MCP connection** to inspect and execute the Supabase database migrations.
- [x] (owner confirmed ref hjxlhzrkcnkpkkgdmsvz) Before applying anything, use the Supabase MCP connection to confirm the exact Supabase project/ref and environment. Confirm that it is the intended project and that the user has authorized migration execution.
- [x] Review the complete pending migration list and verify migration ordering, dependencies, and that no migration is unexpectedly destructive. Resolve duplicate, missing, or out-of-order migration versions first. **[17 Dec 2026, Termux MCP: only 0027 pending (additive table); local 0001->0027 upgrade, downgrade base, upgrade all passed]**
- [x] (Skipped by owner: free plan has no backup) Take/verify a current database backup or recovery point before applying migrations, according to the project's available Supabase backup capability and environment policy.
- [x] (0018-0024 applied, head 0024) Apply **all pending project migrations in order** through the Claude Termux MCP workflow. Do not rerun migrations already recorded as applied; use the migration history/status to determine what is pending.
- [x] Capture the MCP execution output and confirm each migration completed successfully. **[17 Dec 2026, Termux MCP: `Running upgrade 0026 -> 0027`, then `0027 (head)`]**
- [x] (`alembic current` = 0024 head) Re-check Supabase migration history/status after execution and confirm there are no pending migrations and no failed/partially applied migration.
- [x] (tables, FKs, indexes, vector(1536), uuidv7, RLS/marker policies verified in Part 1) Verify the UMCS database objects after migration: tables, columns, foreign keys, indexes, constraints, pgvector extension/vector columns, hardened `public.umcs_uuidv7()` (`SET search_path = pg_catalog`), and RLS/write-marker policies.
- [x] (Part 2) Test RLS and ownership isolation using the intended `authenticated` non-service application role; verify cross-user/tenant access is denied.
- [x] (Part 2: PostgREST on 5 tables; lifecycle_delete on umcs_memory_versions via SQL) Verify write-marker policies (`app.umcs_internal_write` and `app.umcs_lifecycle_delete`) under the `authenticated` role: confirm direct PostgREST `INSERT`/`UPDATE`/`DELETE` writes without the backend transaction-local marker are denied.
- [ ] (Part 2: query + 1536 dim verified; HNSW NOT used by planner, row-count claim unverified) Run a real pgvector similarity query with an owner filter and verify the configured embedding dimension matches the deployed embedding model; confirm HNSW + owner filter still returns the requested number of rows (pgvector iterative scan tuning remains an ANN-owner decision). **[13 Dec: HNSW part verified (see section below); PENDING: deployed embedding model dimension (no CIMS adapter)]**
- [x] Record the target project, migration versions applied, execution date/time, verification results, and any failures in the UMCS implementation record. **[17 Dec 2026, Termux MCP: project hjxlhzrkcnkpkkgdmsvz, applied 0027 on 17 Dec 2026, no failures. Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly. Rolled-back RLS test on `umcs_idempotency_claims`: owner insert/select allowed; other user sees 0; spoofed insert, update, delete and anon select denied]**

**Important:** Do not execute the consolidated migration run before all 10 UMCS architecture prompts have been implemented. Do not expose service-role credentials in frontend code, logs, prompts, or committed files. If project identity, backup/recovery, migration order, or authorization is uncertain, stop and resolve it before applying migrations.

## Prompt 1 manual validation

- [ ] Connect AISL's memory security screening and sensitivity-classification contract (`MemorySecurityGate`); AISL remains the owner of these decisions.
- [ ] Connect AASF's policy decision point for memory read/write authorization; UMCS must not create a second PDP.
- [ ] Confirm trusted owner/provenance verification and authoritative tenant membership before enabling shared-tenant operations.
- [ ] Configure a managed-KMS-backed `SensitiveVaultAdapter` before storing or retrieving sensitive bytes; verify `CONFIDENTIAL`/`SECRET`/vault-linked memories never enter embeddings, vector search, or plaintext context assembly.
- [ ] Confirm the production embedding model and its vector dimension; reconcile it with the migration's configured `vector(1536)` dimension before production embedding writes.
- [ ] Confirm system-wide SREM/operations invocation for the UMCS bounded retention/expiry sweep (the HTTP endpoint `/umcs/maintenance/retention-sweep` is owner-scoped only; SREM owns recurring system-wide scheduling, UMCS owns execution).
- [x] Verify short-term context and long-term memory remain logically separate. **[13 Dec 2026: models/migrations: short-term = table umcs_conversation_context (models.py ConversationContext), long-term = memory_records (user_data.py MemoryRecord); no shared table, no FK between them; separate code paths (store_context/assemble_context short_term vs long_term). Merged only in the response bundle, in separate sections]**
- [x] Verify memory deletion/archive/expiry removes derived embedding and historical sensitive payload data and clears tombstone residue fields (`content_sha256`, `provenance`, `taint`, `idempotency_key`, `source_ref`, `retention_until`, `task_ref`, `run_ref`) while retaining only permitted non-content audit references. **[13 Dec 2026: DONE. Delete and TEMPORARY expiry erase embeddings and clear tombstone residue (verified earlier on PostgreSQL/RLS). DECISION for ARCHIVE (owner delegated the decision, 13 Dec 2026): archive stays REVERSIBLE and does not erase. Embeddings, content and metadata are kept so restore works; the memory is hidden everywhere it matters. Verified over HTTP, SQLite and PostgreSQL/RLS (tests/test_umcs_context_bundle_part4.py::test_b7): archive -> memory no longer in the context bundle; restore -> back in the bundle; earlier PostgreSQL run: archived memory not returned by vector search (retrieval filters status='ACTIVE'). Anyone who wants data removed uses DELETE. No code change for archive.]**
- [x] Verify no raw task-state database was added; UMCS stores only relevant opaque TOME/WORE `task_ref`/`run_ref` references and contextual memory. **[13 Dec 2026: grep of models and migrations 0018-0024: UMCS tables are umcs_memory_versions, embedding(_migrations/_migration_items/active_spaces/embeddings), conversation_context, memory_conflicts, sensitive_vault_records, memory_audit_refs, sensitive_vault_audit; task data exists only as opaque String(128) task_ref/run_ref columns (+ indexes) on umcs_conversation_context and memory_records. No TOME/WORE state table]**

## Prompt 1 fix round 2 manual validation

- [x] Run the full backend suite with `requirements-dev.txt` installed (aiosqlite, pytest-asyncio); confirm SQLite migration upgrade/downgrade/idempotency tests pass (CHECK-constraint drops in batch mode). **[18 Dec 2026, Termux PostgreSQL 18: full backend pytest 2172 passed, 8 skipped, 2 failed only because schema files were missing from `docs/verification/`; after copying them those two test files gave 18 passed (full suite not re-run); migration tests passed]**
- [x] With `TEST_POSTGRES_URL` set, run `test_rls_postgres.py` (uuidv7 and write-marker tests). **[18 Dec 2026, Termux PostgreSQL 18: passed]**
- [x] Verify a vault-linked memory delete/expiry leaves the vault pointer `PENDING_DELETE`, and that only a confirmed adapter delete sets `DELETED`. **[13 Dec 2026: EXPIRY now verified too (local throw-away PostgreSQL 18.2 + pgvector, DB c34_http/c34_pg, `authenticated` role + RLS, fake adapter): TEMPORARY vault-linked memory expired by sweep -> memory EXPIRED, pointer PENDING_DELETE; adapter delete failure keeps PENDING_DELETE and the object; next sweep with working adapter -> DELETED, object erased; audit rows ERROR then SUCCESS; no plaintext in audit rows. Delete path verified earlier]**
- [ ] Verify the advisory lock in `lock_owner_quota` works under the pooled Supabase connection (transaction-level lock only). **[13 Dec: verified on local PostgreSQL with 3 connections: same owner blocks, different owner does not, proceeds after commit, no advisory locks left after commit (transaction-level). NOT verified on the real pooled Supabase connection]**

## Prompt 8 manual validation (Context Assembly & Token-Budget Management)

- [x] Confirm `POST /api/v1/umcs/context/assemble` returns a structured bundle with separated `system_instructions`, `long_term_memories`, `short_term_context`, `task_dependencies`, `execution_state`, `security_decisions`. **[13 Dec 2026: verified over HTTP as users A/B, SQLite and local throw-away PostgreSQL 18.2 + pgvector, DB c34_http/c34_pg, `authenticated` role + RLS; now also WITH an existing short-term context + TEMPORARY memory (200, was 503, F1 fixed)]**
- [x] Confirm internal memory records are NOT surfaced as ordinary chat messages anywhere in the response. **[13 Dec 2026: strict walk of the whole response (no role/message/author/history key at any depth, memory text only under long_term_memories): tests/test_umcs_context_bundle_part4.py::test_b1, SQLite and PostgreSQL/RLS over HTTP]**
- [x] Confirm sensitive/vault fields (`vault_record_id`, `sensitivity`, `key_reference`, `vault_object_ref`) are stripped from the returned bundle. **[13 Dec 2026: real vault-linked memory (vault pointer + memory.vault_record_id) assembled over HTTP: none of the 4 field names, vault object id, key reference, pointer id or memory text in the bundle or in the legacy GET; control memory present. SQLite + PostgreSQL/RLS (test_b2)]**
- [x] Confirm the user command and system instructions are preserved even when the budget is tight (overflow reported, not silently truncated). **[13 Dec: verified over HTTP: budget 1000 with 40 large memories, command and system instructions intact]**
- [x] Confirm TOME task info and WORE execution state are passed through opaquely — UMCS does not interpret or mutate them. **[13 Dec 2026: strict equality over HTTP with nested dict/list/unicode/None/bool payloads (also json.dumps equality, key order), TOME text not copied into other sections; input objects deep-compared before/after, not mutated (test_b3 x2). SQLite + PostgreSQL/RLS]**
- [x] Confirm long-term + short-term deduplication by `content_sha256` works when both sections contain the same memory. **[13 Dec 2026: scenario 1 (same content in both sections): short-term copy dropped, long-term kept, dropped_items_count=1; scenario 2 (different content): both kept, dropped=0 (test_b4 x2, SQLite + PostgreSQL/RLS). Found and fixed finding F4 on the way (see Findings)]**
- [x] Confirm token-budget overflow sets `overflow=true` and lists affected sections in `truncated_sections`. **[13 Dec: verified over HTTP: overflow=true, truncated_sections=['long_term_memories']]**
- [x] Confirm model registry marks historical Gemini values (3.8/3.6/3/2.5 Flash with RPM 5 / TPM 250 000 / RPD 20) as `UNVERIFIED`. **[13 Dec: unit test covers all four; HTTP check confirmed gemini-2.5-flash has model_verified=false]**
- [ ] Verify each Gemini model name, context window, RPM, TPM and RPD against current official Google documentation before enabling in production. Do NOT assume historical values are current. **[13 Dec 2026: NOT verified, registry stays UNVERIFIED. Checked ai.google.dev/gemini-api/docs/rate-limits and aistudio.google.com/docs/models/gemini-2.5-flash on 13 Dec 2026. Docs do not publish per-model RPM/TPM/RPD (they are per project/tier, visible only in AI Studio), so those cannot be matched. Mismatches: `gemini-2.5-flash` is deprecated and since 1 Dec 2026 routes to `gemini-3.5-flash-lite` (input limit 1,048,576 vs registry 1,000,000); docs name `gemini-3-flash-preview`, not `gemini-3-flash`; Gemini 3.6 Flash and 3.8 Flash appear in the docs tables but their exact model codes and limits were not confirmed; RPM 5 / TPM 250 000 / RPD 20 is not in the docs. Owner must read the limits in AI Studio]**
- [x] Confirm `UMCS_CONTEXT_REQUIRE_VERIFIED_MODEL=true` makes the endpoint refuse unverified models with a `model_not_verified` error. **[13 Dec 2026: over HTTP on local throw-away PostgreSQL 18.2 + pgvector, DB c34_http/c34_pg, `authenticated` role + RLS: unverified model -> 503 with error.code == model_not_verified (F2 fixed); verified model (in-process stand-in, registry file unchanged, no model is really VERIFIED) -> 200]**
- [x] Confirm CIMS remains the owner of provider routing; UMCS does not implement a competing provider registry. **[13 Dec 2026: code review only: model_context_config.py is a static table of context window/limits per model id with a default fallback, no routing, no provider selection, no network calls; context_assembly.py only takes model_id and budgets tokens. CIMS adapter itself is not wired/tested]**
- [x] Confirm context assembly metrics are logged without leaking sensitive content (no memory text, no vault refs, no keys). **[13 Dec 2026: log handler on root + all callisto loggers during assemble and GET: only counts/flags/model id are logged; memory text, vault-linked text, vault object id, key reference, TOME text, sensitive field names absent (test_b5, SQLite + PostgreSQL/RLS)]**
- [x] Confirm the legacy `GET /contexts/{conversation_ref}` endpoint still works unchanged. **[13 Dec 2026: 200 for owner with existing short-term context on local throw-away PostgreSQL 18.2 + pgvector, DB c34_http/c34_pg, `authenticated` role + RLS (was 503, F1 fixed); user B gets no A content]**
- [x] Run `pytest tests/test_umcs_prompt8_context_assembly.py` and confirm all tests pass. **[13 Dec: passed in the 13 Dec runs (98-test subset and full suite 1450 passed)]**

## Fix round — 13 December 2026 (local Termux, `~/callisto-umcs`)

Fixed:

- [x] Embedding migration: missing write-marker left the job stuck in `RUNNING` (`embedding_engine.py`).
- [x] Extraction save: embedding was inserted before its version row (`repository.py`).
- [x] Test corrections in 3 test files (old retention rule and migration version, fake embedder, RLS write-marker, expired ORM objects).
- [x] `TEMPORARY` memory now honours a caller `retention_until` shorter than 30 days, including after reuse and completion.

Verified with all fixes:

- [x] Full backend suite: 1449 passed, 1 failed (`test_python_runner_roundtrip_produces_parseable_bundle`, run through the `linker64` wrapper).
- [x] That test passes when run with plain `python3`.
- [x] `mypy app`: no issues in 176 files. `ruff check` and `ruff format --check`: clean.

Pending (manual):

- [ ] Deploy the updated files (nothing from this round is deployed). No new migration.
- [ ] Watch the 10s timing test: it failed twice when run alone (about 13s) and passed in the full run. Limit unchanged.

Note: `TEMPORARY` records created before this fix keep their 30-day deadline. A shorter deadline is stored in metadata key `umcs_retention_deadline` (server-owned).

## HNSW routing for large owners — 13 December 2026

Code done (not yet run against local PostgreSQL):

- [x] `retrieval.py`: owners with more than `umcs_retrieval_hnsw_owner_cutoff` READY embeddings get `SET LOCAL enable_sort = off` on the vector query only, followed straight away by `RESET enable_sort` (also on error).
- [x] Owner-size check is a bounded count (`LIMIT cutoff+1`) on the request session (RLS) with owner + tenant filters.
- [x] Fewer than 10 rows from the HNSW path → the same query is re-run with the normal (exact) plan.
- [x] Exact mode and filters are untouched; `retrieve_memories(hnsw_owner_cutoff=0)` (default) = old behaviour.
- [x] New setting `umcs_retrieval_hnsw_owner_cutoff` (default 1000, `0` disables). No migration.
- [x] New tests: `tests/test_umcs_hnsw_owner_routing.py`.

Pending (manual, local PostgreSQL `p12_hnsw` only — never Supabase/staging):

- [x] `. ./p12_env.sh` then run `py -m pytest tests/test_umcs_hnsw_owner_routing.py tests/test_umcs_prompt7_retrieval.py`, then the full `py -m pytest`, `ruff check .`, `mypy app`. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [ ] Benchmark owners of 100, 500, 1000, 2500, 5000 rows with `~/t/hnsw/bench.py`, cutoff `0` (before) vs forced (after). Record p50/p95, 10 rows, 0 foreign rows, recall@10 >= 0.95. Pick the cutoff from this table; 1000 is only a provisional default.
- [ ] Repeat on 50k total vectors with one owner at 1%.
- [ ] `EXPLAIN ANALYZE`: large owner → HNSW index scan; small owner → btree + exact sort.
- [ ] If the benchmark shows no gain, set the cutoff back to `0` and tell the maintainer; do not keep the change.

## Test re-verification — 13 December 2026 (Termux, `~/callisto-umcs/backend`, `. ~/callisto-umcs/p12_env.sh`)

Verified (read from logs and run directly):

- [x] Full suite, one command, PostgreSQL running: 1450 passed, 0 failed, 0 errors (`~/full_run2.log`).
- [x] Run by name with `-v`, all PASSED in 11.66s:
  - `test_hmac_authenticated_worker_telemetry_detects_network_and_escape_events` (no `--basetemp`)
  - `test_python_runner_roundtrip_produces_parseable_bundle` (`python3 -m pytest`)
  - `test_padding_with_bounded_gap_rules_stays_fast`
  - `test_concurrent_updates_allow_only_one_writer_on_postgres`
- [x] The 26 errors + 1 failure in the older log were all `ConnectionRefusedError` to `127.0.0.1:5432` (PostgreSQL was down), not code failures.

Not verified in this re-run:

- [ ] `ruff check .`, `ruff format --check`, `mypy app` were not re-run after the latest test-file changes.
- [ ] `py` wrapper: the roundtrip test fails under the `py` wrapper ("Permission denied", subprocess cannot start `python3` directly). Use `python3 -m pytest`.
- [ ] 10s timing test: passed alone and in the full run today; keep watching (earlier it took about 13s alone).
- [ ] Two Termux test files were reformatted for Termux (backups in `~/bak/tests-pre-fix/`). They were not diffed against the versions in this zip.

## Part 3 + Part 4 local tests — 13 December 2026 (Termux, local throw-away PostgreSQL 18 + pgvector, `authenticated` role where noted)

Scripts are in `~/t/` on the phone: `lock_check.py`, `mig0020_pg.py`, `ab_api_check.py` (SQLite), `ab_api_pg.py` (PostgreSQL/RLS), `ctx_api_pg.py`, `ctx_rls_repro.py`, `pg_e2e_34.py`, `pg_vault.py`, `secret_api.py`. Databases used: `p12_ab`, `p12_m20` (both throw-away). Nothing was run against Supabase.

### Results
- [x] Advisory lock per owner (local PostgreSQL, 3 connections): serializes same owner, not different owners, transaction-level. Not run on the Supabase pooler.
- [x] Migration 0020 up/down on PostgreSQL with synthetic legacy rows (see the Prompt 3 item above).
- [x] HTTP A/B isolation on PostgreSQL with RLS: A and B each see only their own memories in `context/assemble`, B cannot GET A's memory, B's search never returns A's text; as `authenticated` B with no application filter only B's `memory_records` rows are visible and no foreign context rows.
- [x] CONFIDENTIAL/SECRET: no embedding, no CIMS call, not in vector search, not in context bundle (PostgreSQL/RLS).
- [x] Delete, TEMPORARY expiry, reclassification: embeddings removed, tombstone residue cleared (PostgreSQL/RLS).
- [x] Vault pointer lifecycle (fake adapter): PENDING_DELETE until adapter delete succeeds; failed delete retried by the sweep; audit rows written (PostgreSQL/RLS).

### Findings (open, code not changed)
- [x] **F1 (real bug, PostgreSQL only):** `assemble_context` in `app/umcs/lifecycle.py` refreshes `last_relevant_use_at` / `expires_at` on `ConversationContext` rows and commits, but binds the session with `_bind_read_owner` (no `app.umcs_internal_write` marker). The restrictive UPDATE policy on `umcs_conversation_context` then updates 0 rows and SQLAlchemy raises `StaleDataError`. Result: `POST /umcs/context/assemble` and `GET /umcs/contexts/{conversation_ref}` return 503 (`umcs_operation_failed`) on PostgreSQL whenever the conversation has a short-term context. With no context they return 200. Reproduced twice: over HTTP, and directly (`ctx_rls_repro.py`: fails as shipped, works when `attach_umcs_write_context(session)` is called first). SQLite tests cannot see it because SQLite has no RLS. Suggested fix: use `_bind_write_owner` (or call `attach_umcs_write_context`) before the refresh, plus a PostgreSQL/RLS regression test. **[13 Dec 2026: FIXED (lifecycle.py attach_umcs_write_context before refresh, for the context block and the TEMPORARY-memory block). Re-verified over HTTP on local throw-away PostgreSQL 18.2 + pgvector, DB c34_http/c34_pg, `authenticated` role + RLS: POST /context/assemble and GET /contexts/{ref} 200, context expires_at and TEMPORARY retention_until ~30 days ahead in DB, user B isolated. Regression tests: tests/test_umcs_context_findings_f1_f2.py (passed on PostgreSQL)]**
- [x] **F2:** with `UMCS_CONTEXT_REQUIRE_VERIFIED_MODEL=true` the endpoint raises 503 `model_not_verified`, but the global error handler turns every 5xx into a generic `service_unavailable` body, so the client never sees the code. Consider 422/409 for this case, or let this code through the handler. **[13 Dec 2026: FIXED (AppError(503, code=model_not_verified)). Re-verified over HTTP: status 503, body error.code == model_not_verified; verified model 200]**
- [x] **F3 (one phrasing each, not exhaustive):** `POST /umcs/memories` returned 422 for `my UPI PIN is 482913` and `my website password is hunter2hunter2`, but 201 for `My api_key is sk-1234567890abcdef12345` and `card CVV 123 exp 04/29`. The checklist says CVV/CVC and similar secrets must be rejected; check which CVV phrasings the guard covers and whether API keys are meant to be in scope. **[13 Dec 2026: FIXED in secret_guard.py. Over HTTP on PostgreSQL/RLS: `card CVV 123 exp 04/29`, `my UPI PIN 482913`, `my UPI PIN is 482913`, `my website password is hunter2hunter2` -> 422; `The CVV is printed on the back of the card`, `UPI PIN is required for every payment`, `password reset flow needs review` -> 201. By design an API key (`My api_key is sk-...`) is NOT rejected by this guard (201): AISL classifies it SECRET and it stays out of embeddings, vector search and the context bundle (test_sensitive_content_excluded_and_cims_never_called). Not to be changed]**
- [x] **F4 (real bug, found 13 Dec 2026, SQLite and PostgreSQL):** long-term + short-term deduplication never worked between the two sections. `ConversationContext` has no `content_sha256` and `assemble_context` does not emit one for short-term items, so `assemble_full_context` could never match a short-term row against a long-term memory. Reproduce: create a memory and a short-term context with identical content, POST `/umcs/context/assemble`: content appears in both sections, `dropped_items_count` 0 (`test_b4_same_sha_in_long_and_short_term_is_deduplicated` failed before the fix). The old dedup test only covered long-term vs long-term. Minimal fix: `_dedup_digest()` in `app/umcs/context_assembly.py` derives the digest from the stripped content for items without `content_sha256` (used only for dedup, not added to the output, legacy GET unchanged). After the fix: short-term copy dropped, long-term kept, dropped_items_count 1; different content keeps both. Tests: tests/test_umcs_context_bundle_part4.py (SQLite + PostgreSQL).
- [x] Observation (RESOLVED 13 Dec 2026): memories classified INTERNAL whose text looks like an api key or a prompt injection are not embedded, but they are still included in the context bundle. That may be intended (classification, not content, decides context eligibility); confirm with the owner. **[13 Dec 2026: confirmed first (PostgreSQL/RLS: not embedded, but present in the bundle). DECISION (owner delegated): keep them OUT of the bundle, because the bundle is sent to a model. FIX: `_drop_unsafe_for_bundle()` in app/umcs/lifecycle.py drops long-term memories whose text is secret-like (AISL minimize_sensitive level SECRET, e.g. `api_key is sk-...`) or injection-like (AISL injection_findings), whatever their classification; personal data (e.g. an email) is NOT dropped; only a count is logged. This does not change the F3 design (the API key is still stored as a SECRET memory, not rejected at write). Regression test: tests/test_umcs_context_bundle_part4.py::test_b6, SQLite + PostgreSQL/RLS. Ordinary memory and personal-data memory stay in the bundle.]**

### Part 3 + Part 4 result summary (13 December 2026)
- Done and ticked above: F1, F2, F3, F4 (found and fixed), all Prompt 8 items, short-term/long-term separation, no raw task-state table, CIMS/provider-registry code review, vault-linked memory expiry, ARCHIVE decision (reversible, verified), INTERNAL api-key/injection observation (decision + fix).
- Quality gates: `ruff check .` clean; `ruff format --check app tests` clean (only 21 old migration/otp_test files have pre-existing drift, untouched); `mypy app` 0 errors (176 files); full suite on fresh throw-away pgvector DB with `-ra` and UMCS_TEST_DATABASE_URL set (migrated DB): 1533 passed, 0 failed, 0 skipped (13 Dec 2026, after the INTERNAL/archive decisions). Includes the HNSW tests and all F1-F4, B1-B7 tests, on SQLite and PostgreSQL/RLS.
- [x] GitHub CI (13 Dec 2026, owner screenshot): workflow `ci.yml`, run #9 "update pyproject.toml" (commit fbf8063, branch main) finished with status Success in 2m16s. All 4 jobs green: backend (2m12s), frontend (33s), docker (19s), shell-syntax (5s). Earlier push failed with 110 ruff errors (E501 etc.) because GitHub still had the old `pyproject.toml` without the `E501` ignore for migrations; fixed by pushing the repo `pyproject.toml`. 5 non-blocking warnings remain: Node.js 20 is deprecated for the actions used (backend, frontend, docker, shell-syntax) and frontend `components/layout/sidebar.tsx#L9` `FOCUS_INPUT_KEYS` is defined but never used. Evidence is a screenshot of the run summary, not the raw logs.

### Not done (updated 13 Dec 2026)
- [ ] Gemini model names, context windows and RPM/TPM/RPD: not matchable, docs do not publish per-model RPM/TPM/RPD (AI Studio per tier only); `gemini-2.5-flash` is deprecated and routes to `gemini-3.5-flash-lite`. Registry stays UNVERIFIED. Owner reads the limits in AI Studio.
- [ ] External owners, NOT tested (external, not tested): KMS/vault adapter, AASF PDP/authorizer, AISL live decisions and MemorySecurityGate, CIMS embedding adapter and real embedding model dimension, SREM scheduling (retention sweep invocation), recipient mapping entries, advisory lock on the Supabase pooler, Supabase migration gate.
