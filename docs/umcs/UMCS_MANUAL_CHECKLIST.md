# CALLISTO ECHO — UMCS Manual Implementation Checklist

## FINAL TEST GATE — run ALL tests only after all 10 architecture prompts are complete

Do not treat any test run before Prompt 10/10 as final. After Prompt 10/10:

- [ ] Install `backend/requirements-dev.txt` (needs `aiosqlite`, `pytest-asyncio`, `pytest`, `ruff`, `mypy`).
- [ ] `cd backend && pytest -ra` (full suite) — record passed/failed/skipped exactly; investigate every skip.
- [ ] UMCS set: `pytest tests/test_umcs_foundation.py tests/test_umcs_prompt2_identity_versioning.py tests/test_umcs_prompt3_extraction.py tests/test_umcs_prompt4_vault_security.py tests/test_umcs_prompt4_boundaries.py tests/test_migrations.py tests/test_rls_postgres.py`
- [ ] Migrations: head must be `0021` (or later prompts' head); SQLite upgrade/downgrade/idempotency + `test_0020_maps_legacy_origin_values_and_round_trips` pass.
- [ ] With `TEST_POSTGRES_URL` set to a THROW-AWAY PostgreSQL: `pytest tests/test_rls_postgres.py` (includes `test_umcs_extraction_pipeline_uses_rls_write_marker_and_isolates_owner`); also `UMCS_TEST_DATABASE_URL` concurrency tests in `test_umcs_foundation.py`.
- [ ] `ruff check .` and `mypy app/umcs` (and `mypy app`) clean.
- [ ] Offline PostgreSQL SQL for 0019:0020, 0020:0021 and their downgrades reviewed (`alembic upgrade 0020:0021 --sql`).
- [ ] Run the consolidated Supabase migration gate below, then repeat the RLS tests against the real project's authenticated role.

## Prompt 4 manual validation (Sensitive Vault & Database Security)

- [ ] Inject a real managed-KMS/encrypted-object-store `SensitiveVaultAdapter` (envelope encryption, key rotation, TLS, owner scoping, object + key destruction). None exists; all Vault operations fail closed until it is injected. Verify provider-side encryption at rest and crypto-erasure yourself - this code does not prove it.
- [ ] Inject the real AASF `AASFVaultAuthorizer` (`authorize_vault_access`) in the composition root. UMCS never self-authorizes. Verify PERMIT, DENY, timeout and error all end in a denied Vault operation + a `DENIED` audit row.
- [ ] Vault store: confirm it needs explicit user confirmation + consent reference + future retention + AASF permit; a Vault object must not make data eligible for permanent memory by itself.
- [ ] Vault retrieve: confirm purposes `llm_context` / semantic search are refused; only `user_view`, `security_operation`, `compliance_export` work; decrypted bytes never enter prompts, logs, embeddings or vector search.
- [ ] Vault delete + retention: PENDING_DELETE -> adapter erase -> DELETED; failed adapter delete stays PENDING_DELETE and is retried by `run_retention_sweep`; every outcome has a `umcs_sensitive_vault_audit` row.
- [ ] Authentication secrets (website passwords, UPI PIN, CVV/CVC, similar) are rejected by ordinary memory, context, conflict and Vault writes (422 via API). Spot-check false positives on normal text.
- [ ] Migration 0021 on a disposable Supabase/PostgreSQL copy first: `umcs_sensitive_vault_audit` has RLS + FORCE RLS, `authenticated` has only SELECT/INSERT, UPDATE/DELETE/TRUNCATE denied, inserts without `app.umcs_internal_write` denied; `data_classification_records.tenant_id` backfilled and restrictive policy active.
- [ ] RLS (authenticated role, not postgres/service-role): user A cannot SELECT/INSERT/UPDATE/DELETE user B's memory, context, Vault pointer, Vault audit or classification rows; tenant_id != user UUID is rejected.
- [ ] Service role: confirm no service-role/secret key is in frontend bundles, client responses, app logs or the repo (`test_no_service_role_in_frontend.py`, `test_config_service_role.py`); the privileged allow-list `ALLOWED_PRIVILEGED_OPERATIONS` stays empty unless a reviewed change adds an entry; denied attempts appear in logs as `privileged_operation_denied`.
- [ ] Classification: only PUBLIC/INTERNAL/CONFIDENTIAL/SECRET exist; EXTRA-SENSITIVE -> SECRET. Legacy `SENSITIVE` stays UNRESOLVED until the AISL owner documents an approved mapping - do not map it by guess.
- [ ] Unclassified memories (sensitivity NULL, created via the plain user API) are still eligible for LLM context. Wire AISL classification into that path before production (known remaining risk).
- [ ] Notification recipient isolation (NR-M08): mapping contract and identity tables remain `[VALIDATE WITH UMCS/platform owner]`. Inject a `PlatformRecipientResolver` only after the platform owner confirms it; SREM must authenticate the producer and validate source-to-recipient mapping itself. Missing/ambiguous mapping must deny.
- [ ] Do not claim RLS replaces AASF authorization, and do not claim the logical Vault alone satisfies legal/compliance requirements.

## Prompt 3 manual validation

- [ ] Wire production adapters (extractor, embedding generator, conflict detector, AASF callback, `verify_ownership`, optional AISL `verify_provenance`) in the composition root; none exist yet.
- [ ] Verify live AISL `MemorySecurityGate`/`injection_findings` + AASF PDP decisions (PERMIT, REQUIRE_*, REJECT, timeout) end to end.
- [ ] Verify migration 0020 on a copy of real data: legacy origin values mapped (user_input/conversation->USER, document/external_reference->WEB, system_import->SYSTEM), `source_trust` default UNVERIFIED, downgrade is lossy (WEB/EMAIL -> external_reference).
- [ ] Confirm CONFIDENTIAL (AISL PERSONAL) memories are saved without embedding and never appear in vector search/context.
- [ ] Confirm the embedding model dimension is 1536.
- [ ] Confirm `consent_confirmed` / `instruction_confirmed` flags originate from a real user confirmation flow, not model output.

## Migration execution gate — after all 10 architecture prompts

- [ ] Complete implementation work for **all UMCS architecture prompts (Prompt 1/10 through Prompt 10/10)** before beginning the consolidated database migration run.
- [ ] After Prompt 10/10 implementation is complete, use **Claude in Termux with the configured Supabase MCP connection** to inspect and execute the Supabase database migrations.
- [ ] Before applying anything, use the Supabase MCP connection to confirm the exact Supabase project/ref and environment. Confirm that it is the intended project and that the user has authorized migration execution.
- [ ] Review the complete pending migration list and verify migration ordering, dependencies, and that no migration is unexpectedly destructive. Resolve duplicate, missing, or out-of-order migration versions first.
- [ ] Take/verify a current database backup or recovery point before applying migrations, according to the project's available Supabase backup capability and environment policy.
- [ ] Apply **all pending project migrations in order** through the Claude Termux MCP workflow. Do not rerun migrations already recorded as applied; use the migration history/status to determine what is pending.
- [ ] Capture the MCP execution output and confirm each migration completed successfully.
- [ ] Re-check Supabase migration history/status after execution and confirm there are no pending migrations and no failed/partially applied migration.
- [ ] Verify the UMCS database objects after migration: tables, columns, foreign keys, indexes, constraints, pgvector extension/vector columns, hardened `public.umcs_uuidv7()` (`SET search_path = pg_catalog`), and RLS/write-marker policies.
- [ ] Test RLS and ownership isolation using the intended `authenticated` non-service application role; verify cross-user/tenant access is denied.
- [ ] Verify write-marker policies (`app.umcs_internal_write` and `app.umcs_lifecycle_delete`) under the `authenticated` role: confirm direct PostgREST `INSERT`/`UPDATE`/`DELETE` writes without the backend transaction-local marker are denied.
- [ ] Run a real pgvector similarity query with an owner filter and verify the configured embedding dimension matches the deployed embedding model; confirm HNSW + owner filter still returns the requested number of rows (pgvector iterative scan tuning remains an ANN-owner decision).
- [ ] Record the target project, migration versions applied, execution date/time, verification results, and any failures in the UMCS implementation record.

**Important:** Do not execute the consolidated migration run before all 10 UMCS architecture prompts have been implemented. Do not expose service-role credentials in frontend code, logs, prompts, or committed files. If project identity, backup/recovery, migration order, or authorization is uncertain, stop and resolve it before applying migrations.

## Prompt 1 manual validation

- [ ] Connect AISL's memory security screening and sensitivity-classification contract (`MemorySecurityGate`); AISL remains the owner of these decisions.
- [ ] Connect AASF's policy decision point for memory read/write authorization; UMCS must not create a second PDP.
- [ ] Confirm trusted owner/provenance verification and authoritative tenant membership before enabling shared-tenant operations.
- [ ] Configure a managed-KMS-backed `SensitiveVaultAdapter` before storing or retrieving sensitive bytes; verify `CONFIDENTIAL`/`SECRET`/vault-linked memories never enter embeddings, vector search, or plaintext context assembly.
- [ ] Confirm the production embedding model and its vector dimension; reconcile it with the migration's configured `vector(1536)` dimension before production embedding writes.
- [ ] Confirm system-wide SREM/operations invocation for the UMCS bounded retention/expiry sweep (the HTTP endpoint `/umcs/maintenance/retention-sweep` is owner-scoped only; SREM owns recurring system-wide scheduling, UMCS owns execution).
- [ ] Verify short-term context and long-term memory remain logically separate.
- [ ] Verify memory deletion/archive/expiry removes derived embedding and historical sensitive payload data and clears tombstone residue fields (`content_sha256`, `provenance`, `taint`, `idempotency_key`, `source_ref`, `retention_until`, `task_ref`, `run_ref`) while retaining only permitted non-content audit references.
- [ ] Verify no raw task-state database was added; UMCS stores only relevant opaque TOME/WORE `task_ref`/`run_ref` references and contextual memory.

## Prompt 1 fix round 2 manual validation

- [ ] Run the full backend suite with `requirements-dev.txt` installed (aiosqlite, pytest-asyncio); confirm SQLite migration upgrade/downgrade/idempotency tests pass (CHECK-constraint drops in batch mode).
- [ ] With `TEST_POSTGRES_URL` set, run `test_rls_postgres.py` (uuidv7 and write-marker tests).
- [ ] Verify a vault-linked memory delete/expiry leaves the vault pointer `PENDING_DELETE`, and that only a confirmed adapter delete sets `DELETED`.
- [ ] Verify the advisory lock in `lock_owner_quota` works under the pooled Supabase connection (transaction-level lock only).

## Prompt 8 manual validation (Context Assembly & Token-Budget Management)

- [ ] Confirm `POST /api/v1/umcs/context/assemble` returns a structured bundle with separated `system_instructions`, `long_term_memories`, `short_term_context`, `task_dependencies`, `execution_state`, `security_decisions`.
- [ ] Confirm internal memory records are NOT surfaced as ordinary chat messages anywhere in the response.
- [ ] Confirm sensitive/vault fields (`vault_record_id`, `sensitivity`, `key_reference`, `vault_object_ref`) are stripped from the returned bundle.
- [ ] Confirm the user command and system instructions are preserved even when the budget is tight (overflow reported, not silently truncated).
- [ ] Confirm TOME task info and WORE execution state are passed through opaquely — UMCS does not interpret or mutate them.
- [ ] Confirm long-term + short-term deduplication by `content_sha256` works when both sections contain the same memory.
- [ ] Confirm token-budget overflow sets `overflow=true` and lists affected sections in `truncated_sections`.
- [ ] Confirm model registry marks historical Gemini values (3.8/3.6/3/2.5 Flash with RPM 5 / TPM 250 000 / RPD 20) as `UNVERIFIED`.
- [ ] Verify each Gemini model name, context window, RPM, TPM and RPD against current official Google documentation before enabling in production. Do NOT assume historical values are current.
- [ ] Confirm `UMCS_CONTEXT_REQUIRE_VERIFIED_MODEL=true` makes the endpoint refuse unverified models with a `model_not_verified` error.
- [ ] Confirm CIMS remains the owner of provider routing; UMCS does not implement a competing provider registry.
- [ ] Confirm context assembly metrics are logged without leaking sensitive content (no memory text, no vault refs, no keys).
- [ ] Confirm the legacy `GET /contexts/{conversation_ref}` endpoint still works unchanged.
- [ ] Run `pytest tests/test_umcs_prompt8_context_assembly.py` and confirm all tests pass.
