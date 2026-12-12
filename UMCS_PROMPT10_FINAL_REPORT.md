# UMCS Prompt 10/10 — Final Audit (delta report)

Scope: static review of the uploaded `callisto-echo.zip` UMCS code + 3 fixes + new tests.
Not all 25 validation areas were deep-verified; see status matrix.

## Fixed in this prompt (3 source files)
| # | Finding | Fix |
|---|---------|-----|
| F1 | `assemble_context` (long-term memory list) did not exclude `trust_status=QUARANTINED` or `source_trust=BLOCKED` records (quarantine only removed embeddings, so recency-based context still returned them). | ORM filter added (`lifecycle.py`). |
| F2 | Exact + semantic retrieval SQL (3 sites) excluded QUARANTINED but not `source_trust=BLOCKED`. | `AND (m.source_trust IS NULL OR m.source_trust <> 'BLOCKED')` in `retrieval.py` x2, `lifecycle.py` x1. |
| F3 | `attach_user_context` checked `in_transaction()` before the dialect, so SQLite tests reusing a session raised (documented in Prompt 8 report as ~21 failing tests). PostgreSQL behaviour unchanged. | Dialect check moved first (`db/rls.py`). |

## Status matrix (three separate statuses)
| Component | Designed | Implemented + locally tested | Real-world validated |
|---|---|---|---|
| UUIDv7 identity (U1) | Yes | Yes — executed this session (5000 ids: v7, RFC4122 variant, unique, monotonic) | No |
| Provenance fields (U5) | Yes | Code present; tests exist in repo, NOT re-run here | No |
| Notification recipient (fail closed) | Yes | Yes — executed this session (missing/ambiguous/error/mismatch all denied; claimed user id ignored) | No |
| 30-day retention + protected task states (U7) | Yes | Pure-policy functions executed this session; DB sweep tests NOT re-run | No |
| Ownership boundaries (no TOME/WORE/SREM import, no service-role, no 2nd authz engine/state machine) | Yes | Yes — static tests executed this session | No |
| QUARANTINED/BLOCKED exclusion (F1/F2) | Yes | SQL/ORM text checks executed (fail on old code, pass on new); DB behavioural test written, SKIPPED here (aiosqlite missing) | No |
| pgvector / ANN / RLS on live PostgreSQL | Yes | NOT executed (no PostgreSQL, no deps in sandbox) | No |
| Embedding migration, conflict/versioning, context overflow, task recovery, vault | Yes | Tests exist in repo (Prompts 2–9); NOT re-run here | No |
| Gemini quota/context values | Yes | Marked UNVERIFIED in `model_context_config.py` | No |

## Test evidence (actual)
Environment: Python 3.12.3; `pytest`, SQLAlchemy, FastAPI, aiosqlite NOT installed; no network.
Executed with a throwaway stdlib runner (not shipped) on `tests/test_umcs_prompt10_final_audit.py`:
- Fixed code: 14 passed, 0 failed, 1 skipped (DB-backed test, aiosqlite missing).
- Original code (negative control): 11 passed, 3 failed (F1, F2, F3 checks), 1 skipped.
The pre-existing UMCS suites (Prompts 1–9) were NOT executed here. Earlier reports' pass counts are theirs, not re-verified.

## Ownership validation (static)
UMCS imports AISL (screening, taint types, classification vocabulary) and AASF (decision status) only through extraction; no import of TOME/WORE/SREM; no provider SDK or service-role usage in `app/umcs`. Retention reads TOME/WORE state via an injected resolver and fails closed. Legacy `SENSITIVE` is not mapped; `EXTRA-SENSITIVE` -> `SECRET`.

## Remaining risks / not changed (needs owner decision)
1. `POST /memories` and `POST /memories/save` bypass the extraction pipeline: no AISL screening/AASF permit; only the local `secret_guard`. Records are stored UNVERIFIED, `sensitivity=NULL`, and are retrievable. Decide: route through AISL gate, or restrict to explicit user-authored content.
2. `is_instruction_like` is stored but not used as a retrieval/context filter. AISL must define the policy.
3. `RETRIEVE` audit write failures are swallowed (retrieval proceeds without audit).
4. User-facing `/maintenance/retention-sweep` passes no TOME/WORE resolver, so task-linked temporary records are preserved indefinitely until SREM wires a resolver (safe, but never purged).
5. `secret_guard.py` keeps a UMCS-local regex list overlapping AISL `sensitive_data.py`. Left as documented fail-closed guard; consolidate via an AISL API later.
6. Recipient resolver requires `tenant_id == user_id` (matches repo-wide `tenant_id == str(user_id)` convention); platform owner must confirm.

## Unresolved (not finalized)
Notification mapping contract and identity-table references: **[VALIDATE WITH UMCS/platform owner]**.

## Next steps
Install deps and run full `pytest backend/tests -k umcs`; run PostgreSQL+pgvector tests (`test_umcs_prompt5_postgres_pgvector.py`, `test_rls_postgres.py`); resolve risks 1–2; verify Gemini limits via CIMS; authorized real-world pilot testing.

## Recommendation: **PARTIALLY READY**
Boundaries and fail-closed behaviour are present in code, and the fixes close two concrete exposure paths. But PostgreSQL/pgvector/RLS and the full UMCS suite were not executed in this review, risks 1–2 are open, and nothing is real-world validated. No claim of production readiness or absolute security.
