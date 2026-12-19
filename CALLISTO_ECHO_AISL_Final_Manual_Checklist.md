# CALLISTO ECHO — AISL Final Manual Checklist (After Prompt 14)

**Do not run SQL migrations until the migration review is complete and explicit operator approval is given.**

## A. Before any non-production pilot

- [x] Confirm the active source branch contains Prompt 1–14 changes and remove the two exact stale files listed in `DELETE-FILES-PROMPT14.txt`. (Both stale files are absent in the Round 2/3 ZIP; single revision `0010`.)
- [x] Install the development dependencies from `backend/requirements-dev.txt` (includes `aiosqlite`) and rerun the DB-backed test modules. (SQLite: done in Termux and the AI sandbox. PostgreSQL 16 throwaway DB: 1139 passed, 0 skipped, Round 3. Real Supabase not run.)
- [ ] Review the complete Alembic SQL chain from `0001` through `0016`; confirm single head `0017` (Round 3 added `0017`). (Single head `0017` confirmed; chain applies cleanly and downgrade base / upgrade head / downgrade 0016 / upgrade head all pass on a throwaway PostgreSQL 16 (Round 3). Line-by-line SQL review still open.)
- [ ] Apply migrations only to a disposable/non-production database after approval. (Round 3: applied only to a throwaway local PostgreSQL 16 in the AI sandbox, never to Supabase or any operator database. Operator approval is still required for the Supabase test project.)
- [ ] Verify PostgreSQL RLS/FORCE RLS, client-role revocations, service-role grants, append-only triggers, retention and hash-chain verification. (Round 3: verified on plain PostgreSQL 16 with Supabase-like stub roles; see Round 3 table. NOT yet verified on real Supabase.)
- [ ] Configure `PostgresAISLEventSink`; verify database outage causes safe hold/fail-closed behavior. (Round 3: `safe_record_event` raises `PostgreSQLUnavailable` on a dead PostgreSQL. Sink wiring with the real `DATABASE_URL` and a live outage mid-request still open.)
- [ ] Connect real NEIA capture and compact-IR producer; run raw/compact tampering and taint-survival tests.
- [ ] Connect the actual AASF PDP and test PERMIT, DENY, REQUIRE_APPROVAL, timeout and unavailable cases.
- [ ] Connect UMCS Supabase Vault with scoped AASF permits; test unavailable, rotation and recovery.
- [ ] Connect CIMS provider registry/change events, processing terms and maintained dependency advisory feed.
- [ ] Connect the supported antivirus/reputation provider and private quarantine object storage; test timeout/unavailable paths.
- [ ] Connect actual WORE/tool transport and verify run/step binding and safe execution handoff.
- [ ] Configure shared Redis replay/usage stores and real mTLS identities for agent traffic.
- [ ] Connect the actual vector database; test tenant/document ACLs at query time and after reranking.
- [ ] Connect incident owner adapters and verify every containment/recovery action is authorized by AASF.
- [ ] Execute all 42 S1–S10 probes with concrete adapters; no `NOT_RUN` may be counted as PASS.
- [ ] Complete Aadhaar legal review before enabling non-protective Aadhaar processing.
- [ ] Obtain written security-owner sign-off before any limited pilot.

## B. Explicitly not approved by this checklist

- [ ] No production migration.
- [ ] No production traffic enablement.
- [ ] No absolute-security or legal-compliance claim.

## Re-verification run (2026-12-11, Termux MCP, AI-assisted, NOT an independent audit)

Scope: read-only checks plus a full local test run in `~/Callisto-echo-p14`. **No source file was changed in this run.** No database was contacted; no migration was executed.

| Item | Result | Evidence / limit |
|---|---|---|
| `backend/app/db/models/aisl.py` present | YES | 68 lines, 3 tables; operator-pasted copy from Spck editor is textually identical to the Termux copy |
| ORM matches migration 0010 | YES | columns, lengths, constraint names, PK `(id, version)`, indexes compared by reading both files |
| `from app.db.models import aisl`, metadata load | OK | 48 tables, no duplicate-table error |
| Alembic heads | single head `0016` | chain 0001-0013, 0015, 0016 (no 0014, as intended); checked with Alembic ScriptDirectory |
| Stale files (`aisl_jailbreak.py`, `0010_aisl_jailbreak.py`) | ABSENT in Termux project; STILL PRESENT in the ZIP snapshot | The ZIP has two files with revision `0010`. Delete them per `DELETE-FILES-ROUND1.txt` before using the ZIP as a source of truth |
| Test suite (SQLite, `APP_ENV=test`, short `--basetemp`) | 1061 passed, 1 failed, 6 skipped (129 s) | failed: `test_python_runner_roundtrip_produces_parseable_bundle` (Termux blocks direct exec of python; environment limit, not counted as PASS); skipped 6: `test_rls_postgres.py` needs real PostgreSQL |
| First run with default tmp dir | 1 extra failure (`AF_UNIX path too long`) | disappears with short `TMPDIR`/`--basetemp` |
| RLS / FORCE RLS / REVOKE / downgrade in 0011-0016 | present | text/AST check; 0016 has one `_secure()` call for each of its 6 tables; 0015 applies `_secure_table` in a loop (line 237) that was not read in full |
| Imports vs `requirements.txt` | only `spacy` missing, optional and try/except guarded | AST scan of `app/` and `migrations/` |
| Retention purge deletes evidence of open incidents | CONFIRMED (matches open finding 1, HIGH) | `aisl_purge_expired_security_data()` in 0015 deletes by `retention_expires_at` only; `aisl_forensic_evidence` has no hold column. Needs a new migration and operator approval |

Not done in this run: ruff, mypy, line-by-line review of AISL invariants, `PostgresAISLEventSink` failure paths, adapter contracts (NEIA, AASF, UMCS, CIMS, WORE, etc.), any PostgreSQL/Supabase test. The 42 S1-S10 probes remain NOT_RUN.

**Note:** the "Test environment" section below lists test-only accounts; the operator confirmed on 2026-12-11 that these are test credentials only, so no action is needed.

## Deep review: event sink and fail-closed callers (2026-12-11, Termux MCP, AI-assisted, NOT independent)

Method: line-by-line reading of `security_monitoring.py` (record/verify/sink/purge), `orchestrator.py` `_emit`, `ingress.py`, `aasf_adapter.py`, the AASF endpoint call site, `core/lifespan.py` wiring and migration 0015; plus reproduction attempts and 15 new local tests. SQLite only; nothing was run on PostgreSQL. **No production source file was changed in this review** (only a new test file was added).

Verified fail-closed behaviour (now covered by `tests/test_aisl_event_sink_review.py`)
- Database outage: `safe_record_event` raises `PostgreSQLUnavailable`; it never reports success.
- Orchestrator, ingress and the AASF provider let that exception propagate (no ALLOW result, no payload); the AASF endpoint maps it to `503 aisl_unavailable`; the chat gate and input-DLP path return HOLD.
- Event insert, chain-head update and detection rules share one transaction; a rule failure rolls back both (no partial record).
- Tamper detection: edited row, deleted middle/tail row, forged head, deleted head, re-sequenced row. Tenant chains are independent.
- Only allow-listed, redacted attributes are stored; unknown keys (prompt, payload, ...) are dropped.
- BLOCK/QUARANTINE/UNKNOWN are never recorded as routine inspections; naive timestamps raise instead of being dropped.

Open findings from this review (nothing below was changed)
1. MEDIUM, operator decision: if `DATABASE_URL` is not set, `lifespan.py` leaves the event sink unset and the orchestrator silently skips recording. Decide whether non-test environments must refuse to serve without a sink.
2. MEDIUM, needs migration + approval: no `UNIQUE(tenant_id, chain_sequence)`; only `event_hash` is unique. Fork prevention relies on the PostgreSQL advisory lock plus the head-row lock, which SQLite tests cannot exercise.
3. MEDIUM, design limit: `aisl_event_chain_heads` is writable by `service_role` and the chain has no external anchor. Someone holding backend credentials can rewrite events and head together; whole-chain truncation is undetectable. Consider periodic external anchoring of head hashes.
4. LOW, needs migration + approval: `aisl_purge_expired_security_data()` sets `aisl.retention_purge=on` (transaction-local) and never resets it. Harmless today because `service_role` has no DELETE on events; it becomes a bypass if DELETE is ever granted.
5. LOW: detection-rule evaluation runs inside the event transaction, so a rule bug loses the event itself (caller gets an exception). Fail-closed, but consider persisting the event first and evaluating rules separately.
6. LOW: `to_input` records REQUIRE_APPROVAL / REQUIRE_CLARIFICATION / ALLOW_WITH_RESTRICTIONS as severity INFO, action INSPECTION_COMPLETED (the exact outcome stays in `verdict`). Left unchanged because metrics/rules may depend on the labels.
7. LOW: ingress merges a jailbreak-detector result after the orchestrator has emitted its event, so the stored event does not carry `jailbreak:*` finding IDs or the `jailbreak_risk_detected` reason. An outcome mismatch could NOT be reproduced (20 attempts: 10 phrases x user/document), so no code change was made.
8. LOW: event IDs are random and there is no idempotency key; no retry exists today, but a caller that retries after an ambiguous commit failure could create a duplicate.
9. Event retention is a fixed 365 days regardless of severity or open incident (see HIGH finding 1: purge ignores open incidents; no legal-hold mechanism exists anywhere in the repo).

Tests (Termux, `APP_ENV=test`, SQLite): full suite 1076 passed, 1 failed, 6 skipped. The 1 failure is `test_python_runner_roundtrip_produces_parseable_bundle` (Termux cannot exec python directly; environment limit). The 6 skips need real PostgreSQL. All 15 new tests passed on the first run against unchanged code, so they document existing behaviour; they found no new code bug.

Still NOT reviewed line by line: taint propagation, context boundary/pipeline, tool_security, policy_enforcement/evaluator, rag_security, file_security, execution_isolation, quarantine, supply_chain, policy_management, and the external adapter ports (NEIA, AASF, UMCS, CIMS, WORE, TOME, IARE, SREM/BREM/DREM, SRE, Redis, mTLS, antivirus, object storage, vector DB). Ruff and mypy have not been run.

## Test environment (provided by operator, 2026-12-11) - TEST ONLY, not real users

Supabase project name: Test Ai ecosystem
Supabase project ID: hjxlhzrkcnkpkkgdmsvz

| Test user | Login email | Password |
|---|---|---|
| A | testuserA@gmail.com | 8262988331 |
| B | testuserB@gmail.com | 8262988331 |
| C | testuserC@gmail.com | 8262988331 |
| D | testuserD@gmail.com | 8262988331 |
| E | testuserE@gmail.com | 8262988331 |

- Use only with this test project, never with production.
- Recorded only: no login, connection or migration has been run or verified yet.


## Round 2 (2026-12-11, AI-assisted, NOT an independent audit)
Scope: code remediation only; no DB connection, no migration touched. Tests were NOT run in the authoring sandbox (no pytest/sqlalchemy/fastapi, no network); operator must run the suite in Termux and record counts.
- D3 verified: duplicate 0010 files absent. Revision 0014 missing from versions/ (owner to confirm).
- D1 done in code: AISL-protected routes (`get_aisl_ingress`, `get_aisl_gate`, AASF decision endpoint) return 503 without an event sink outside APP_ENV=test.
- 1.1 tenant/user-scoped risk history (ingress tracker, persistence, jailbreak engine). Old stored hashes are no longer reachable.
- 1.2 `persistence_degraded_count` + `aisl_risk_history_degraded`; `max(local, db)`.
- 1.3 event committed first, rules in new session; rule failure still raises. Retry may duplicate until 1.6.
- 1.4 labels for REQUIRE_APPROVAL / REQUIRE_CLARIFICATION / ALLOW_WITH_RESTRICTIONS (severity LOW).
- 1.5 timeouts in quarantine, RAG, memory (not `write_memory`). Vector-store upsert idempotency NOT confirmed (owner info missing).
- 1.7 9 signatures JB-HIN-001..006, JB-OBF-001..003, PENDING SECURITY REVIEW, version jb-sig-rebuilt-2. Checked with a stdlib harness only; no coverage claim.
- Not reproduced before fixing (tests written with the fix, never run red): all items.
- NOT DONE: Phase 2 line-by-line review; PG-only tests (Phase 4); items 1.6, P1-P7 are proposals only (docs/AISL_ROUND2_MIGRATION_PROPOSALS.md). No backend-ci.yml: ci.yml backend job already runs ruff, mypy, pytest with PostgreSQL. ci.yml gained a `bash -n` job for staging_isolation.sh. ruff 430 errors in ci.yml backend job remain unreported/untouched.
- 6 RLS skips and 42 S1-S10 probes: NOT_RUN. Status: PARTIALLY COMPLETE (not production-ready).

- [x] Round 2: run full suite in Termux (`sh $HOME/t/run.sh tests`) and record counts; fix any failure in the new/changed tests. (Termux log 2026-12-11 07:24: 1118 passed, 1 failed, 6 skipped. The 1 failure is `test_python_runner_roundtrip_produces_parseable_bundle`, a Termux exec limit; it passes in the AI sandbox. No failure in new/changed tests.)
- [ ] Round 2: security owner reviews JB-HIN-*/JB-OBF-* signatures; approve or reject D2 proposals (P1-P7, 1.6).
- [ ] Round 2: owner confirms vector-store upsert idempotency and revision 0014.

## Round 3 (2026-12-11, AI-assisted, NOT an independent audit): automated checks that could be run without external services
Scope: ran the Round 2 snapshot (the uploaded ZIP) in the AI sandbox against a throwaway local PostgreSQL 16, plus ruff/mypy on Termux. No Supabase or operator database was contacted. No existing source or migration file was changed. One new test file was added: `backend/tests/test_aisl_postgres_integration.py`.

Limit: the sandbox PostgreSQL uses stand-in roles (`anon`, `authenticated`, `service_role`) and a stub `auth` schema, not real Supabase. Results show the migration SQL and app logic behave as intended on PostgreSQL; they do not prove Supabase configuration (PostgREST exposure, Vault, pooler, real JWT roles).

| Check | Result | Evidence / limit |
|---|---|---|
| Full suite, SQLite | 1119 passed, 20 skipped | AI sandbox, Python 3.12; the 20 skips are the PG-only tests |
| Full suite with PostgreSQL enabled | 1139 passed, 0 skipped | includes the 6 RLS tests and 14 new PG tests (after migration 0017) |
| `test_rls_postgres.py` (6 tests) | 6 passed | needs roles `anon` and `service_role` to exist first (the test stubs only create `authenticated`; migration 0010 revokes from `anon`). Not a migration bug, but add both roles to the test STUBS |
| Migrations 0001-0017 on PostgreSQL | apply OK, head 0017 | downgrade base, upgrade head, downgrade 0016, upgrade head: all OK |
| RLS and FORCE RLS on all 19 `aisl_*` tables | YES | no table missing either flag |
| `anon` / `authenticated` access to AISL tables and purge function | DENIED | no grants, no policies (default deny) |
| `service_role` on events | SELECT/INSERT only | UPDATE and DELETE on `aisl_security_events` denied; DELETE on `aisl_forensic_evidence` and `aisl_event_chain_heads` denied |
| Immutability triggers on events (UPDATE/DELETE) | BLOCKED | even for the table owner |
| 40 concurrent writers, one tenant | OK | no errors, sequences 1..40 contiguous, chain verifies |
| Two tenants concurrently | OK | chains independent and valid |
| Edited row, deleted tail row (trigger disabled to simulate a DB attacker) | DETECTED | `verify_event_chain` returns False |
| Database outage | FAIL-CLOSED | `PostgreSQLUnavailable` raised |
| Retention purge of expired events | OK | only expired rows deleted; chain still verifies via anchor |
| ruff (Termux, 0.15.19) | 832 findings | 572 E501 line-too-long, 100 I001, 87 E701/E702; only 16 non-style findings (unused imports, 2 B904, 2 B905, 1 unused variable `reserved_task` in `model_abuse.py`); no security bug among them |
| mypy (Termux, `mypy app`) | 124 errors in 23 files | 44 missing annotations, 40 union-attr, 13 attr-defined; worst files `execution_isolation.py` (31), `redteam/live_probes.py` (27), `jailbreak/feedback.py` (14). Typing debt, not a runtime failure; not fixed |

Findings re-checked on real PostgreSQL, then fixed by new migration 0017 (NOT yet applied to any operator database)
- HIGH finding 1 (was confirmed): an open incident's forensic evidence was deleted by `aisl_purge_expired_security_data()`. 0017 makes the purge skip evidence of incidents with `closed_at IS NULL`. Evidence of closed incidents is still purged (tested). There is still no separate legal-hold flag; only open incidents are protected.
- MEDIUM finding 2 (was confirmed): the database accepted a duplicate `(tenant_id, chain_sequence)`. 0017 adds unique index `uq_aisl_security_events_chain_sequence` on the same key the chain head uses (NULL tenant = global chain). Tested for a tenant chain and the global chain. Before applying to a database that already has events, run the duplicate pre-check in the migration docstring.
- LOW finding 4: 0017 resets `aisl.retention_purge` to `off` at the end of the purge function (tested).
- MEDIUM finding 3 is NOT fixed: `service_role` can still UPDATE `aisl_event_chain_heads`. Design limit; external anchoring is still open.
- Events referenced by an open incident can still expire by time (fixed 365 days); only forensic evidence is guarded. Decide whether events need the same guard.
- Downgrading 0017 restores the old purge function, which brings finding 1 back.
- Revision numbering: 0014 is intentionally missing and 0017 is the new head. If other architectures add migrations before this one is applied, renumber `down_revision` so there is a single head.

Still NOT done and cannot be done without the operator or external services
- Supabase test project: no login, connection or migration has been run (credentials in the "Test environment" section were not used).
- All adapter items in section A (NEIA, AASF PDP, UMCS Vault, CIMS, antivirus, WORE, Redis, mTLS, vector DB, incident owners) and the 42 S1-S10 probes: NOT_RUN.
- Line-by-line review of the modules listed as not reviewed above, and the full Alembic SQL review.
- Aadhaar legal review and written security-owner sign-off.
- Status: still PARTIALLY COMPLETE, not production-ready.

- [x] Round 3: add roles `anon` and `service_role` to the STUBS in `tests/test_rls_postgres.py`. (18 Dec 2026: 15 errors on a role-less cluster before, 15 passed after; migration chain up/down/up OK, head `0028`.)
- [x] Round 3: migration `0017` created for findings 1, 2 and 4 (open-incident guard, UNIQUE chain sequence, marker reset); tested on throwaway PostgreSQL 16. Still to do: operator approval before applying to any real database.
- [ ] Round 3: decide whether a separate legal-hold flag and an event guard for open incidents are needed.
- [ ] Round 3: run `tests/test_aisl_postgres_integration.py` on the Supabase test project (or a PostgreSQL with real Supabase roles) after approval.

## Overall status (2026-12-11, honest summary)

The AISL manual checklist is NOT complete. The operator has finished 2 of 12 architectures, so the large integration checks below can only run after all 12 exist.

Done (automated, no external services): dependencies and DB-backed tests (SQLite and throwaway PostgreSQL); migration chain 0001-0017 applies and reverses on PostgreSQL; RLS/FORCE RLS, client-role denial, service-role limits, append-only triggers, hash-chain tamper detection, concurrency and fail-closed on outage; findings 1, 2 and 4 fixed in migration 0017 with tests; ruff and mypy run (style and typing debt only).

Waiting for the other architectures / external services: NEIA capture and compact-IR, AASF PDP, UMCS Vault, CIMS feeds, antivirus and quarantine storage, WORE/tool transport, Redis and mTLS, vector database ACLs, incident owner adapters, and the 42 S1-S10 probes with concrete adapters.

Needs a human: apply 0017 (and the rest) to the Supabase test project, full SQL review, security-owner review of JB-HIN/JB-OBF signatures, vector-store idempotency and revision 0014 confirmation, Aadhaar legal review, written security-owner sign-off.
