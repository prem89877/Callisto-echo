# CALLISTO ECHO AISL — Code Remediation Round 1

**Status: CODE REMEDIATION PARTIALLY COMPLETE** (not production-ready)
All code and test files below are applied in ~/Callisto-echo-p14.

## Changes
- NEW app/db/models/aisl.py (ORM for migration 0010)
- REBUILT, originals lost, security review pending: jailbreak_compat.py, persistence.py, notification_dlp.py, policies/jailbreak_signatures_v1.toml
- UPDATED policies/jailbreak_v1.toml ([handling] declarations)
- FIXED sensitive_data.py (scanner failure gives generic notification)
- FIXED shared_contracts.py (migration could map BLOCK to ALLOW)
- UPDATED jailbreak/engine.py (jailbreak + secret gives BLOCK)
- NEW tests: models/migration parity, event hash chain and DB outage
- FIXED test fixtures: RAG outage test (integrity_key, structured AASF decision); migration table set now includes AISL tables
- DELETED with approval: see DELETE-FILES-ROUND1.txt

## Tests (final, Termux, 2026-12-11, packages from the project's own backend/.venv)
1059 passed, 1 failed, 6 skipped.
- Failed: test_python_runner_roundtrip (PermissionError launching python; Termux limitation).
- Needs a short --basetemp on Termux (AF_UNIX path length).
- ruff and mypy not installed (ruff does not build on this phone); lint/type checks NOT run.
- The venv was seeded from the old project's venv (read only). A stray top-level "tests" folder
  shipped by the locally built cryptography package was removed from the new venv.
- Backup: ~/Callisto-echo-p14-backup-20261211.tar.gz (state after these changes, without .venv).

## Static checks
- AISL tables in migrations 0010-0016: RLS, FORCE and REVOKE statements are present in each file (text check only,
  not per table, not run on PostgreSQL).
- Imports: spacy is optional and guarded; no other missing runtime package seen.

## Remaining
- Security review of rebuilt files and signature rules; persistence.py is untested against any database.
- rag_security, policy_enforcement, quarantine and neia/aasf adapters show no explicit timeout in the module;
  confirm whether callers bound these calls, then add timeouts.
- Full AISL invariant review (Phase D), retention/evidence review (E), per-table grant/trigger/downgrade review (F),
  adapter contract review (G).
- Run lint and type checks on a computer or CI.
- External owner contracts/infrastructure still missing; 42 S1-S10 probes NOT_RUN.

## First-pass review (2026-12-11, by the same AI that rebuilt the files; NOT independent)
Method: pattern checks, offline SQL rendering and targeted reading. Not a line-by-line audit.
Latest full run: 1061 passed, 1 failed (Termux python permission), 6 skipped. Supersedes the figure above.

Fixed
- 10s fail-closed timeout on AASF calls (RAG, memory, policy enforcement) and RAG vector search.

Checked, no defect seen
- All 19 AISL tables: RLS, FORCE and REVOKE in rendered SQL (not run on PostgreSQL).
- Exception handlers returning "allowed/true" that were inspected fail closed.
- pip check: no broken requirements.

Open findings
1. HIGH: retention purge (migration 0015) deletes expired forensic evidence and events even when the
   incident is still open. Changing a migration needs operator approval.
2. MEDIUM: forensic_evidence, incident_actions, policy_evaluation_audit have no append-only trigger.
3. MEDIUM: rebuilt persistence.py hashes the conversation id without tenant; reused ids would share risk history.
4. MEDIUM: rebuilt jailbreak signatures are few and English-only.
5. CHECK: aisl_tool_execution_state has no explicit GRANT; verify backend access on the test project.
6. LOW: quarantine storage, embed, scanner and vector upsert calls have no timeout (writes need idempotency first).
7. LOW: ingress silently falls back to in-memory risk history if the database write fails.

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

**Handling warning:** the "Test environment" section below stores test-account passwords in plain text. Remove or rotate them before this file or ZIP is shared or pushed to GitHub.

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
- Do not commit this section to a public repository.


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
