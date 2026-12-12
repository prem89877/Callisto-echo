# UMCS Prompt 4 - Sensitive Vault & Database Security (implementation report)

## Important finding about the supplied update zip
`CALLISTO_ECHO_UMCS_PROMPT4_AUDITED_COMPLETE_UPDATED_FILES.zip` was built on an OLDER codebase. Applying it would have
removed Prompt 2/3 work (e.g. repository.py 1167->327 lines, lifecycle.py 1273->539, extraction.py 773->266; 25+ functions
such as `create_extracted_memory_with_embedding`, `restore_memory`, `list_memories`, `UMCSConflictError`) and its migration
0021 referenced a column (`sensitivity_classification`) that does not exist in this project, so it would fail. It was
therefore NOT applied. Prompt 4 was re-implemented on top of the current project, reusing the safe ideas.

## What already existed (verified, unchanged)
Canonical 4-level classification CHECK constraints, CONFIDENTIAL/SECRET exclusion from embeddings/vector search/context,
RLS + write-marker policies on every UMCS table, owner/tenant filters, vault pointer table, retention -> PENDING_DELETE flow,
service-role key rejection as anon key, empty privileged allow-list, AISL `normalize_classification` (SENSITIVE unresolved).

## Files changed (see FILES-CHANGED-UMCS-PROMPT4.txt)
New: `umcs/secret_guard.py`, `umcs/vault_service.py`, `umcs/notification_recipient.py`, migration `0021`, two test files.
Modified: `umcs/models.py`, `umcs/repository.py`, `umcs/lifecycle.py`, `db/rls.py`, `db/models/security.py`,
`security/privileged.py`, `tests/test_migrations.py` (head 0020 -> 0021), `docs/umcs/UMCS_MANUAL_CHECKLIST.md`.

## Boundaries implemented
- Vault service: AASF-gated store/retrieve/delete, explicit consent + retention, owner==actor, tenant==owner, JWT-bound
  session check on PostgreSQL, no LLM/search purposes, ACTIVE + non-expired objects only, fail closed without adapter.
- Append-only `umcs_sensitive_vault_audit` (opaque references only), RLS + FORCE RLS, authenticated = SELECT/INSERT only.
- Retention sweep now writes Vault audit rows; failed adapter deletes stay PENDING_DELETE.
- Authentication-secret guard on memory create/update/extract, context, conflict and Vault writes.
- `data_classification_records.tenant_id` + restrictive tenant RLS policy.
- Privileged-operation attempts are logged (denied/allowed, name only).
- Notification recipient resolution: ignores producer-supplied user IDs; missing/ambiguous/cross-tenant mapping denies.

## Test results (honest)
- `tests/test_umcs_prompt4_boundaries.py`: 28 cases executed in this sandbox through a minimal pytest shim (real pytest,
  SQLAlchemy and aiosqlite are not installable here - no network): 28 passed, 0 failed.
- `tests/test_umcs_prompt4_vault_security.py` and `tests/test_migrations.py`: only syntax-checked (`py_compile`); NOT executed.
- Full existing suite NOT run. No PostgreSQL/Supabase RLS test ran. No migration was executed.

## Unresolved contracts / remaining risks
1. No managed KMS/object-store adapter and no live AASF Vault authorizer exist yet; Vault stays fail-closed.
2. Notification identity/mapping tables: `[VALIDATE WITH UMCS/platform owner]` - not invented.
3. Legacy `SENSITIVE` mapping: unresolved by design (AISL-owned; no approved mapping supplied).
4. Memories created through the plain user API have `sensitivity` NULL and remain context-eligible until AISL classification is wired in.
5. Short-term context rows have no classification column (only the secret guard protects them).
6. MVP tenant model: tenant_id == user UUID; no multi-user tenant membership.
7. RLS does not replace AASF authorization; a logical Vault does not by itself satisfy legal/compliance requirements.
8. Migration 0021 is unverified on real PostgreSQL; run it on a disposable copy first.
