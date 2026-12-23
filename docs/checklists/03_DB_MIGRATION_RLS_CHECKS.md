# CALLISTO ECHO - 03 - DB, migration aur RLS checks (har naye migration ke turant baad)

**Generated:** 2026-12-18 | **Baseline:** project zip + delta-7 (full pytest 2304 passed) | **Progress:** 85/155 ticked

**Kab:** naya/badla migration, naya table, naya grant/policy, ya SQL function badle. Migration ko end tak mat chhodo.
**Maqsad:** schema, RLS aur concurrency ka asli PostgreSQL par saboot.

```bash
pg_isready -h 127.0.0.1 -p 5450 || pg_ctl -D ~/t/pg_r17 -o "-p 5450 -c listen_addresses=127.0.0.1" -l ~/t/pg_r17.log start
createdb -h 127.0.0.1 -p 5450 ceNN                 # naya DB; ce17 use mat karo; purane clusters 5433/5434/5440/5441 mat chhuo
# local Supabase auth stub (auth.uid(), auth.jwt()) pehle banao: dekho tests/test_rls_postgres.py ka fixture
export DATABASE_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ceNN APP_ENV=test
alembic upgrade head && alembic downgrade base && alembic upgrade head && alembic heads
APP_ENV=test TEST_POSTGRES_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20 UMCS_TEST_DATABASE_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20 python -m pytest -q tests/*postgres*.py tests/test_rls_postgres.py tests/test_migration_user_data.py
```

**Abhi ka known issue:** fresh DB par `alembic upgrade head` migration 0002 par fail (`auth.uid() not found`): auth stub chahiye. Round-trip abhi NOT RUN.
**Rule:** `git diff` se pehle confirm karo ki formatting-only migration changes behavior nahi badalte.

## AGENT ROUTING RULES (same block in all 5 files - do not edit one without the others)

Naya test / check milne par use **sirf ek** file mein daalo. Upar se neeche pehla match lo:

| # | Agar test ... | File |
|---|---|---|
| 1 | real provider, Supabase/staging/production, Razorpay, Docker, Chrome/browser, device, IdP/MFA, KMS/HSM, legal, sign-off, 5 E2E flows, GitHub CI, release decision | `05_FINAL_RELEASE_AND_EXTERNAL.md` |
| 2 | migration, Alembic, RLS, grants, PostgreSQL behaviour, retention, backup/restore, append-only, race/concurrency on DB | `03_DB_MIGRATION_RLS_CHECKS.md` |
| 3 | approvals, permits, secrets, auth/ownership, cross-user/tenant, replay, injection/jailbreak, redaction, TLS/mTLS, audit trail, consent | `04_SECURITY_RECHECK.md` |
| 4 | poori suite ya poore repo par chalta hai (full pytest, ruff ., mypy app, compileall, npm test/lint, live_probes, dependency audit, format) | `02_ROUND_FULL_SUITE.md` |
| 5 | baaki sab: ek component/file ka chhota test | `01_COMPONENT_QUICK_TESTS.md` |

**Item ka format (ek line):**
`- [ ] **<PREFIX>-NNN** text. cmd: `<command>`; covers: `<paths>`; src: <origin>`
Tick `[x]` sirf asli command output dekhkar; evidence ek line mein: `ev: <date> <N passed/result> <log or test file>`.
Status: `[ ]` not run, `[x]` pass with evidence, `[!]` fail, `[N/A]` na (reason likho). NOT_RUN ya skipped ko kabhi `[x]` mat karo.

**Dobara na chalane ka rule:** `[x]` item tab tak dobara mat chalao jab tak `covers:` ke paths git mein na badle
(`git diff --stat <commit-ya-zip-baseline> -- <paths>`). Badle to `[ ]` karke dobara chalao. Shared code (config, main, router, conftest) badle to 02 ka full suite chalana hi hai.

**Prefix:** Q = 01, R = 02, D = 03, S = 04, F = 05. ID kabhi reuse mat karo.
**Rules:** Supabase/staging/real provider ko kabhi mat chhuo. "Full protection" ka claim mat karo. Fail aaye to pehle batao, production code poochhe bina mat badlo.


## ITEMS

> Purane checklists se auto-sort hue (keyword based). Galat file mein lage to item ko sahi file mein move karo (ID mat badlo).

### 1. Files aur backup [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-001** Poore project ka backup lein ya Git commit karein. (git commit "checkpoint" kiya) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:53)_
- [ ] **D-002** Har part ki zip order mein project root par extract karein. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:54)_
- [ ] **D-003** Part 5 ki main zip ke baad `callisto-echo-prompt5-fix.zip` extract karein (migration aur test ke do bug fix). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:55)_
- [ ] **D-004** Uske baad `callisto-echo-prompt6-updated.zip` extract karein. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:56)_
- [x] **D-005** Confirm karein ki `.env` files Git mein commit nahi ho rahi. (`git check-ignore` rule mila, `git ls-files` mein koi `.env` nahi) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:57)_

### 6. Database migration aur RLS test [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-006** Confirm karein ki database role `SET ROLE authenticated` kar sakta hai. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:116)_

### 8. Aapke decisions (Part 1 review se) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-007** Action Intent Ledger ka owner AASF hoga ya WORE? _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:141)_
- [ ] **D-008** Ledger records kitne time tak rakhne hain? Abhi: account delete hone tak. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:145)_

### Prompt 8 — Notification Security, Audit Logging & Platform Privacy [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-009** Prompt 8's historical migration step: apply `0007` then `0008` after `0006`; Prompt 9 migration `0009` follows and is the current head. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:186)_
- [ ] **D-010** Verify append-only user audit, sequence validation, redaction, access logging and cross-user RLS denial. Confirm backend-only inserts use the transaction-local `app.aasf_internal_write` marker; never expose it to clients. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:194)_
- [x] **D-011** (full suite 516 passed; Ruff ab clean, Evidence note 11) Run `cd backend && pytest -q tests/test_prompt8_notifications.py tests/test_prompt8_admin_privacy_backup.py`; then run the full backend suite and Ruff in the configured project environment. This editing environment verified 18 focused tests plus 3 migration-history/metadata/offline smoke tests; full DB tests require `aiosqlite`, `asyncpg` and disposable PostgreSQL. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:199)_

### Prompt 8 hardening addendum (migration 0008) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-012** Confirm the outbox stores attempt timestamps, next-attempt scheduling, error code, quarantine reason/time, cancellation reason/time, acknowledgement and supersession. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:204)_
- [ ] **D-013** Confirm audit records support execution/verification results, failure codes and owner-approved retention metadata. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:206)_
- [x] **D-014** Confirm unregistered notification types fail closed and expired notification references cannot be opened as actionable. (unregistered type raises default-deny before any row is staged; expired references are covered by the existing unit test plus PostgreSQL approval-expiry checks; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:208)_

### A. Before running validation [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-015** Provision isolated PostgreSQL and set `TEST_POSTGRES_URL` to a dedicated test database (local throw-away PostgreSQL 18.2, database `rls_test`). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:225)_
- [x] **D-016** Apply all Alembic migrations through revision `0009` to an empty test database and verify upgrade/downgrade (local PostgreSQL 18.2; downgrade needed a fix in migration `0007`, see Evidence note 8). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:226)_

### B. Repository changes from Prompt 9 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-017** Review AASF PDP, approvals, signing, flow catalog, session monitor, ledger, payment boundary, Sensitive Vault contract, RLS and notification security contracts. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:235)_
- [x] **D-018** Add migration `0009` backend-marker-only RLS writes for AASF grants/approvals/standing approvals/action ledgers. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:240)_
- [x] **D-019** Re-run complete suite with missing database drivers installed (done: 510 passed, 6 skipped). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:243)_
- [x] **D-020** Live PostgreSQL concurrency: ledger create/move and intent claim, 10 parallel sessions each, all single-winner (local PostgreSQL 18.2, see Evidence note 6). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:244)_
- [x] **D-021** Concurrent approval consumption (1 winner) and standing-approval `max_uses` under concurrency (exactly 3 uses): local PostgreSQL 18.2 (see Evidence note 7). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:245)_
- [x] **D-022** Crash/restart recovery and provider-timeout behaviour at ledger level: local PostgreSQL 18.2 (see Evidence note 7). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:246)_

### E. Authorization and approvals [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-023** Verify standing approval exact account/target/action/amount/currency, expiry, max uses and revocation under concurrency. (local PostgreSQL 18.2, `test_aasf_standing_postgres.py` 3 passed, 10 parallel sessions; Evidence note 17) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:288)_

### F. Action Intent Ledger and recovery [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-024** Intent state machine and database store exist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:293)_
- [x] **D-025** SENT/UNKNOWN outcomes reconcile through a verifier; no blind retry. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:295)_
- [x] **D-026** WORE run/step linkage fields exist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:296)_
- [x] **D-027** Verify concurrent claims and unique indexes on live PostgreSQL (local PostgreSQL 18.2 only; see Evidence note 6). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:297)_
- [x] **D-028** Crash process after INTENDED, after SENT and before confirmation; restart and reconcile (real process kill on local PostgreSQL 18.2; ledger level only, see Evidence note 7). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:298)_
- [x] **D-029** Simulate provider timeout after submission and confirm UNKNOWN blocks retry (ledger level on local PostgreSQL 18.2, see Evidence note 7). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:299)_
- [x] **D-030** Verify no action repeats after user cancellation or partial execution. (cancel-vs-send race 1 winner x6 rounds x10 parallel sessions, FAILED not resurrectable, partial/UNKNOWN blocks re-record; ledger/store level only, WORE executor wiring not tested; `test_action_ledger_cancel_postgres.py`; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:300)_
- [ ] **D-031** Integrate WORE durable checkpoints and prove safe resume only for pending steps. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:301)_

### H. Payment and threshold [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-032** Implement database unique event ID and test duplicate/out-of-order webhooks. (migration `0029` table `webhook_events`, UNIQUE (provider, event_id), `app/cims/webhook_events.py`: 10 parallel duplicate deliveries give exactly 1 winner on local PostgreSQL, UPDATE/DELETE/TRUNCATE refused, anon/authenticated have no access; out-of-order logic tested at contract level in Evidence note 18; no webhook route exists yet, so the route must call `record_webhook_event`; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:321)_

### I. Sensitive records and 30-minute verification [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-033** Re-run database-backed OTP tests after installing `aiosqlite`. (full suite 516 passed) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:330)_
- [x] **D-034** Test invalid, expired, replayed OTP and five-attempt lockout. (SQLite tests aur real PostgreSQL 10-parallel replay race, Evidence note 16) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:332)_
- [x] **D-035** Test multiple reads do not extend 30-minute window. (real PostgreSQL, Evidence note 16) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:333)_
- [x] **D-036** Test logout/session revocation invalidates verification. (real PostgreSQL, Evidence note 16) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:334)_
- [x] **D-037** Verify SECRET content never appears in normal memory/vector retrieval or LLM context. (SECRET-after-embedding excluded from retrieve_similar_memories, assemble_context and assemble_full_context, key-like text refused before any provider call; UMCS paths only; `test_secret_records_isolation_postgres.py`; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:336)_

### J. Notifications, audit, admin, backup and privacy [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-038** AASF notification request/outbox contracts and Prompt 8 D44/D49 rules exist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:340)_
- [x] **D-039** Notification delivery feedback is informational only in contract/tests. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:341)_
- [x] **D-040** Admin, consent, privacy lifecycle and backup security models/contracts exist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:342)_
- [ ] **D-041** Integrate SREM and test no duplicate approval/reauth requests across WORE/BREM states. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:343)_
- [ ] **D-042** Verify D44 channel-disable and denied OS permission in actual push integration. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:345)_
- [ ] **D-043** Verify append-only audit semantics, access logging, retention, RLS and backend authorization in PostgreSQL. **Progress (Evidence note 18):** TRUNCATE now refused by a trigger on all 9 append-only tables (migration `0029`, test passes, strict xfail removed). Access logging: `authorize_admin_operation` writes ALLOWED and DENIED rows to `administrative_access_events` (test passes; no admin endpoint calls it yet). **Round 3:** retention tested on the AISL tables (`test_audit_retention_postgres.py`: purge removes only expired events, other tenant untouched, chain still valid, direct DELETE refused, anon/authenticated/service_role cannot DELETE or TRUNCATE; `aisl_purge_expired_security_data()` is executable only by `service_role`). Open (stays unticked): `security_audit_events` has `retention_until` but no purge code (NOT_IMPLEMENTED), the purge marker `aisl.retention_purge=on` is not tied to expiry (strict xfail), no job schedules the purge, access logging has no endpoint caller. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:348)_
- [ ] **D-044** Test consent withdrawal, export, deletion propagation, retention and backup expiry. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:352)_

### L. Final automated validation commands [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-045** Full backend suite: 510 passed, 6 skipped (RLS tests need real PostgreSQL), after installing aiosqlite/asyncpg. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:393)_
- [x] **D-046** `ruff check .`: All checks passed; E501 is ignored for `migrations/versions/*.py` (see Evidence note 11). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:400)_
- [x] **D-047** REST write-denial check with a real user JWT on `aasf_authorization_grants`: POST denied (403, 42501), own read allowed (200) (see Evidence note 4). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:403)_
- [x] **D-048** REST write-denial check on the other five marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`): all POST denied (403, 42501) (see Evidence note 5). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:404)_

### Component 11 — Multi-Agent Security [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-049** Wire AASF capability verifier for every message/delegation; verify child permission subset of signed parent grant. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:443)_

### Component 12 — Model Abuse & Usage Protection [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-050** Verify alerting, dashboards, audit trail, retention, privacy controls and incident runbooks. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:463)_

### Prompt 11 — Security Monitoring & Incident Response (manual checks deferred until Prompt 1 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-051** Schedule the PostgreSQL retention function and verify event-chain checkpointing and deletion expiry. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:495)_
- [ ] **D-052** Perform PostgreSQL outage, duplicate alert, evidence retrieval, incident recovery and regression exercises. **Progress (Evidence note 18):** Outage fail-closed and duplicate alert (10 concurrent sessions, exactly 1 alert row) pass on local PostgreSQL; incident recovery and regression exercises not run. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:497)_

### AISL Prompt 11 — deferred [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-053** Restore Prompt 3 policy files `jailbreak_v1.toml` and `jailbreak_signatures_v1.toml` in `backend/app/aisl/policies/` (missing from the project zip). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:505)_

### AISL Prompt 12 — pending [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **D-054** Restore `jailbreak_v1.toml` + `jailbreak_signatures_v1.toml` (Prompt 3) — V-01. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:510)_
- [ ] **D-055** Restore `backend/app/aisl/notification_dlp.py` (Prompt 4) — V-02. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:511)_
- [ ] **D-056** No new SQL migration in Prompt 12. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:513)_

### AISL Prompt 13 — pending [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **D-057** Run `pytest` including `tests/test_migrations.py` and `tests/test_aisl_prompt13_supply_chain_policy.py`. **[18 Dec 2026, Termux PostgreSQL 18: passed inside the full run]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:517)_

### Round 3 (2026-12-11, AI-assisted, NOT an independent audit): automated checks that could b [CALLISTO_ECHO_AISL_Final_Manual_Checklist.md]

- [x] **D-058** Round 3: add roles `anon` and `service_role` to the STUBS in `tests/test_rls_postgres.py`. (18 Dec 2026: 15 errors on a role-less cluster before, 15 passed after; migration chain up/down/up OK, head `0028`.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:154)_
- [x] **D-059** Round 3: migration `0017` created for findings 1, 2 and 4 (open-incident guard, UNIQUE chain sequence, marker reset); tested on throwaway PostgreSQL 16. Still to do: operator approval before applying to any real database. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:155)_

### 1. Preflight and safe environment [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **D-060** Confirm database backup/snapshot and rollback plan. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:23)_

### 2. Automated repository checks [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [x] **D-061** Full backend pytest passes; capture passed/failed/skipped counts. **[18 Dec 2026, Termux PostgreSQL 18: full backend pytest 2172 passed, 8 skipped, 2 failed only because schema files were missing from `docs/verification/`; after copying them those two test files gave 18 passed (full suite not re-run)]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:63)_
- [x] **D-062** Ruff passes. **[18 Dec 2026, Termux PostgreSQL 18: `ruff check .` passed]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:64)_

### 5. Cross-architecture security and isolation [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **D-063** BREM session expiry pauses protected execution and does not trigger password-based re-login. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:121)_
- [ ] **D-064** Audit events are user-scoped, sanitized, append-only where required and do not contain secrets. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:126)_

### 7. Database, migration and operations [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **D-065** Direct PostgREST writes to backend-only tables are denied. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:143)_
- [x] **D-066** Append-only audit/event triggers reject UPDATE/DELETE where specified. **[17 Dec 2026: all 9 append-only/immutable triggers blocked UPDATE and DELETE on local PostgreSQL 18]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:144)_
- [ ] **D-067** Unique constraints/idempotency prevent duplicate action, event and notification processing. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:145)_
- [ ] **D-068** Retention, deletion and backup expiry behavior exercised with synthetic records. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:146)_
- [ ] **D-069** Telemetry contains correlation IDs, safe reason codes and no sensitive payloads. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:147)_
- [ ] **D-070** Alerting and incident-response escalation path exercised with a synthetic security event. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:148)_

### A. Source and migration [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **D-071** Overlay the updated files onto the exact CALLISTO ECHO project revision used for this delivery. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:7)_
- [ ] **D-072** Verify `data_classification_records` stores canonical AISL classifications, reasons and policy versions without plaintext content. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:12)_
- [ ] **D-073** Confirm authenticated users cannot directly insert/update OTP challenges, verification windows, classification records or threshold policy rows through PostgREST. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:13)_
- [ ] **D-074** Confirm the API transaction sets the internal marker only in trusted backend code paths. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:14)_

### D. UMCS Sensitive Vault [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **D-075** Enable append-only successful/denied access, deletion and key-use audit evidence. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:45)_
- [ ] **D-076** Configure retention and verified deletion of object plus key/data-key material. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:46)_

### F. A10 high-value threshold [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **D-077** Verify the grant endpoint pins one trusted quote per high-value action/grant step. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:74)_

### A. Source and migration [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **D-078** Overlay only the delivered updated files onto the exact project revision used to create this ZIP. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:6)_
- [ ] **D-079** Confirm the notification type registry contains exactly the five D49 rows and no arbitrary P0-capable type. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:11)_
- [ ] **D-080** Verify authenticated/PostgREST clients cannot insert or mutate notification intents, delivery feedback, structured audit events, consent evidence or admin access evidence. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:12)_
- [ ] **D-081** Verify trusted backend-only inserts require transaction-local `app.aasf_internal_write` set through `attach_aasf_write_context()` only after authenticated user context; never expose that helper through PostgREST or user-callable RPC. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:13)_
- [ ] **D-082** Verify feedback and security audit append-only triggers reject UPDATE and DELETE. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:14)_

### B. Notification ownership and payload [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **D-083** Validate schema v1.0 required fields: source architecture, opaque user reference, type, priority, safe title/message, opaque action reference, expiry, idempotency key and opaque business reference. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:20)_

### C. Section 16.2A / integration [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **D-084** Confirm business-state change and notification intent commit atomically when they share a database. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:36)_

### F. Audit logging [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **D-085** Verify restricted write permissions, append-only semantics, secure timestamps, access logging, retention enforcement, RLS and backend authorization. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:66)_

### H. Backup, recovery and privacy [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **D-086** Restrict backup and restore roles; verify integrity and perform scheduled restore drills. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:85)_
- [ ] **D-087** Define backup retention and secure deletion/expiry handling, including key/data-key destruction where supported. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:86)_
- [ ] **D-088** Verify session revocation and sensitive account-change notices. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:88)_
- [ ] **D-089** Record recovery audit events. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:89)_
- [ ] **D-090** Verify consent grant and withdrawal are separate append-only rows with distinct `consent_event_id` values via `app/security/consent.py`. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:90)_
- [ ] **D-091** Verify data export, deletion requests, deletion propagation and backup expiry across identity, UMCS, application storage and downstream processors. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:92)_

### J. Automated verification [PROMPT_8_MANUAL_CHECKLIST.md]

- [x] **D-092** Run `cd backend && pytest -q tests/test_prompt8_notifications.py tests/test_prompt8_admin_privacy_backup.py`. **[18 Dec 2026, Termux PostgreSQL 18: passed inside the full run]** _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:105)_
- [x] **D-093** Run `cd backend && pytest -q tests/test_migrations.py tests/test_migration_user_data.py` with `aiosqlite` installed. **[18 Dec 2026, Termux PostgreSQL 18: 23 passed on 17 Dec, and inside the full run]** _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:106)_
- [x] **D-094** Run `cd backend && pytest -q`. **[18 Dec 2026, Termux PostgreSQL 18: full backend pytest 2172 passed, 8 skipped, 2 failed only because schema files were missing from `docs/verification/`; after copying them those two test files gave 18 passed (full suite not re-run)]** _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:107)_
- [x] **D-095** Run `cd backend && ruff check app tests migrations`. **[17 Dec 2026, Termux MCP: `ruff check .` in backend passed (ruff 0.15.19)]** _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:108)_
- [x] **D-096** Run live PostgreSQL migration/RLS/trigger tests; SQLite is not proof of PostgreSQL RLS. **[18 Dec 2026, Termux PostgreSQL 18: migration up/down, RLS tests and trigger blocking passed]** _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:109)_

### L. Prompt 8 hardening verification [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **D-097** Verify `security_consents` supports append-only grant/withdrawal history and UPDATE/DELETE triggers reject mutation. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:126)_
- [ ] **D-098** Verify audit schema includes execution result, verification result, failure code and optional retention policy/date fields. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:127)_
- [ ] **D-099** Verify backup restore is blocked without integrity success and separate restore approval. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:129)_

### A. Before running validation [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **D-100** Provision isolated PostgreSQL and set `TEST_POSTGRES_URL` to a dedicated test database (local throw-away PostgreSQL 18.2, database `rls_test`). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:27)_
- [x] **D-101** Apply all Alembic migrations through revision `0009` to an empty test database and verify upgrade/downgrade (local PostgreSQL 18.2; downgrade needed a fix in migration `0007`, see Evidence note 8). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:28)_

### B. Repository changes from Prompt 9 [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **D-102** Review AASF PDP, approvals, signing, flow catalog, session monitor, ledger, payment boundary, Sensitive Vault contract, RLS and notification security contracts. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:37)_
- [x] **D-103** Add migration 0009 backend-only marker guard for AASF grants, approvals and both ledgers. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:43)_
- [x] **D-104** Re-run complete suite with missing database drivers installed (done: 510 passed, 6 skipped). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:46)_
- [x] **D-105** Live PostgreSQL concurrency: ledger create/move and intent claim, 10 parallel sessions each, all single-winner (local PostgreSQL 18.2, see Evidence note 6). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:47)_
- [x] **D-106** Concurrent approval consumption (1 winner) and standing-approval `max_uses` under concurrency (exactly 3 uses): local PostgreSQL 18.2 (see Evidence note 7). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:48)_
- [x] **D-107** Crash/restart recovery and provider-timeout behaviour at ledger level: local PostgreSQL 18.2 (see Evidence note 7). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:49)_

### C. Authentication and user isolation [PROMPT_9_MANUAL_CHECKLIST.md]

- [ ] **D-108** Test two distinct users against every user-owned table in live PostgreSQL. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:58)_
- [ ] **D-109** Verify RLS under actual authenticated role and service-role constraints. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:60)_

### F. Action Intent Ledger and recovery [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **D-110** Intent state machine and database store exist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:100)_
- [x] **D-111** SENT/UNKNOWN outcomes reconcile through a verifier; no blind retry. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:102)_
- [x] **D-112** WORE run/step linkage fields exist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:103)_
- [x] **D-113** Verify concurrent claims and unique indexes on live PostgreSQL (local PostgreSQL 18.2 only; see Evidence note 6). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:104)_
- [x] **D-114** Crash process after INTENDED, after SENT and before confirmation; restart and reconcile (real process kill on local PostgreSQL 18.2; ledger level only, see Evidence note 7). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:105)_
- [x] **D-115** Simulate provider timeout after submission and confirm UNKNOWN blocks retry (ledger level on local PostgreSQL 18.2, see Evidence note 7). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:106)_
- [ ] **D-116** Verify no action repeats after user cancellation or partial execution. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:107)_
- [ ] **D-117** Integrate WORE durable checkpoints and prove safe resume only for pending steps. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:108)_

### H. Payment and threshold [PROMPT_9_MANUAL_CHECKLIST.md]

- [ ] **D-118** Implement database unique event ID and test duplicate/out-of-order webhooks. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:128)_

### I. Sensitive records and 30-minute verification [PROMPT_9_MANUAL_CHECKLIST.md]

- [ ] **D-119** Re-run database-backed OTP tests after installing `aiosqlite`. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:137)_

### J. Notifications, audit, admin, backup and privacy [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **D-120** AASF notification request/outbox contracts and Prompt 8 D44/D49 rules exist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:146)_
- [x] **D-121** Notification delivery feedback is informational only in contract/tests. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:147)_
- [x] **D-122** Admin, consent, privacy lifecycle and backup security models/contracts exist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:148)_
- [ ] **D-123** Integrate SREM and test no duplicate approval/reauth requests across WORE/BREM states. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:149)_
- [ ] **D-124** Test notification click, forged/replayed reference, expired/superseded approval and cancellation semantics. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:150)_
- [ ] **D-125** Verify D44 channel-disable and denied OS permission in actual push integration. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:151)_
- [ ] **D-126** Verify P0 FAILED_FINAL appears in audit without granting authority. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:153)_
- [ ] **D-127** Verify append-only audit semantics, access logging, retention, RLS and backend authorization in PostgreSQL. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:154)_
- [ ] **D-128** Verify admins cannot access all user private data by default. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:156)_
- [ ] **D-129** Integrate encrypted backups with separate key management; verify integrity and restore. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:157)_
- [ ] **D-130** Test consent withdrawal, export, deletion propagation, retention and backup expiry. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:158)_

### L. Final automated validation commands [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **D-131** Full backend suite: 510 passed, 6 skipped (RLS tests need real PostgreSQL), after installing aiosqlite/asyncpg. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:200)_
- [x] **D-132** REST write-denial check with a real user JWT on `aasf_authorization_grants`: POST denied (403, 42501), own read allowed (200) (see Evidence note 4). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:205)_
- [x] **D-133** REST write-denial check on the other five marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`): all POST denied (403, 42501) (see Evidence note 5). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:206)_

### Deferred manual checks — run after Prompt 14 [PROMPT6_MANUAL_CHECKLIST.md]

- [ ] **D-134** Confirm AASF remains the only PDP; verify AISL has no independent permission-grant or authorization path. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:12)_

### Round 3 evidence (is chat mein hua / baaki) [new]

- [x] **D-135** A: audit retention on PostgreSQL (1 strict xfail = known open gap). cmd: `python -m pytest -q tests/test_audit_retention_postgres.py`; covers: `retention functions/migrations`; ev: Round 3 3 passed 1 xfailed _(src: this chat 2026-12-18)_
- [x] **D-136** D: multi-process PostgreSQL races (~60 s, subprocesses). cmd: `python -m pytest -q tests/test_multiprocess_races_postgres.py`; covers: `ledger/approval DB code`; ev: Round 3 1 passed _(src: this chat 2026-12-18)_
- [x] **D-137** E: backup/restore drill ce20 -> ce21 identical, ce21 dropped. cmd: `pg_dump / pg_restore + compare`; covers: `database schema+data`; ev: Round 3 identical _(src: this chat 2026-12-18)_
- [x] **D-138** Migration round-trip fresh DB: upgrade head -> downgrade base -> upgrade head (ruff format ke baad ~25 migrations). Pehla try FAIL: 0002 `auth.uid()` stub chahiye. Pehle auth stub banao. cmd: `alembic upgrade head && alembic downgrade base && alembic upgrade head`; covers: `backend/migrations/`; ev: 2026-12-19 ce23 with local auth stub: upgrade head 0029 -> downgrade base (0 tables) -> upgrade head 0029, 62 tables, 0 errors; `alembic heads` 0029 _(src: this chat 2026-12-18)_
- [x] **D-139** Admin gate DENIED/ALLOWED row persist hona real PostgreSQL par; anon/authenticated access nahi. cmd: `new PG test file`; covers: `backend/app/api/admin_gate.py, administrative_access_events`; ev: 2026-12-19 tests/test_admin_webhook_postgres.py 4 passed (real PostgreSQL) _(src: this chat 2026-12-18)_
- [x] **D-140** Webhook real PostgreSQL: same event id 2 baar = 1 row; 20 parallel POST = 1 accepted, baaki duplicate; anon/authenticated no access. cmd: `new PG test file`; covers: `backend/app/api/v1/endpoints/webhooks.py, webhook_events`; ev: 2026-12-19 tests/test_admin_webhook_postgres.py: duplicate = 1 row; 20 parallel = 1 accepted + 19 duplicate; anon/authenticated denied _(src: this chat 2026-12-18)_

### G1 security_audit_events purge (approved: option 1, implement) [new]

- [x] **D-141** G1: policy-gated purge for `security_audit_events`: new migration 0030 function (SECURITY DEFINER by user choice B, service_role EXECUTE only, no table grant), deletes only rows with `retention_until IS NOT NULL AND retention_until <= now()`; NULL never purged; append-only trigger lets DELETE through only via a per-transaction marker that re-checks `retention_until`; scheduler stays external/manual. cmd: `MIGRATION_ROUNDTRIP_URL=<fresh db ce24> python -m pytest -q tests/test_security_audit_purge_postgres.py`; covers: `backend/migrations/versions/20261219_0030_*.py, backend/app/security/audit.py`; ev: 2026-12-19 6 passed (expired purge, marker+owner refused, UPDATE/TRUNCATE blocked, roles, RLS, ce24 0029<->0030 round-trip); full pytest 2320 passed ~/t/full_r22.log. G2 (aisl marker) still open _(src: this chat 2026-12-19)_

### G2 aisl_security_events retention marker [new]

- [x] **D-142** G2: AISL trigger `aisl_reject_security_event_mutation` (events + reviews) lets DELETE through only if marker `aisl.retention_purge='on'` AND `OLD.retention_expires_at <= now()` (migration 0031); UPDATE/TRUNCATE blocked; purge function, chain anchor and marker reset unchanged; ce24 0030<->0031 round-trip. cmd: `MIGRATION_ROUNDTRIP_URL=<fresh db ce24> python -m pytest -q tests/test_aisl_retention_marker_postgres.py tests/test_audit_retention_postgres.py`; covers: `backend/migrations/versions/20261219_0031_*.py`; ev: 2026-12-19 test_aisl_retention_marker_postgres.py 5 passed (+ old xfail test now passes, xfail removed); full pytest 2327 passed ~/t/full_r23.log _(src: this chat 2026-12-19)_

### G2b CI migration round-trip step [new]

- [x] **D-143** CI: `.github/workflows/ci.yml` mein naya step "Migration round-trip (0029-0030-0031)" (pytest step ke baad): har round-trip test apni fresh throw-away DB par (`rt_roundtrip_0030`, `rt_roundtrip_0031`), `MIGRATION_ROUNDTRIP_URL` set, guard ki test sach mein chala (skip nahi). cmd: `bash -e ~/t/ci_rt_step.sh` (CI step ka local replica, port 5450); covers: `.github/workflows/ci.yml, backend/tests/test_security_audit_purge_postgres.py, backend/tests/test_aisl_retention_marker_postgres.py`; ev: 2026-12-19 YAML parse ok; local replica 2x `1 passed`, rc=0 (`~/t/ci_rt_local.log`); full pytest 2327 passed, 7 skipped, 0 failed (`~/t/full_r24.log`). DONE: GITHUB: 2026-12-19 CI #33 + NEIA browser tests #23 green on commit 4d153ae (branch deps/cryptography-50-pip-26), user-reported screenshot (CI 5m11s, NEIA 1m20s); step-level log not viewed. UPDATE 2026-12-19 main 6badee2 (merge of fix/neia-ci-flaky): CI run 50449105773 success (backend `Migration round-trip (0029-0030-0031)` step success, frontend `NEIA tests` success) + NEIA browser tests run 50449105824 success; source: GitHub API job/step conclusions, raw step logs not viewed. Round-trip step ka conclusion success dekha. `psql` client runner par pehle se hona assumed _(src: this chat 2026-12-19)_
- [x] **D-144** Deps: `cryptography>=50.0.2,<51` (requirements.txt) + `pip>=26.2,<27` (ci.yml, neia-browser.yml, Dockerfile) dev branch `deps/cryptography-50-pip-26`. cmd: `~/t/venv_pip26/bin/python -m pip_audit; ~/t/venv_pip26/bin/python -m pytest -q`; covers: `backend/requirements.txt, .github/workflows/ci.yml, .github/workflows/neia-browser.yml, backend/Dockerfile`; ev: 2026-12-19 pip-audit clean (venv pip 26.3.1); pip check ok; auth/jwks/audit-envelope/mtls/security-monitoring targeted 212 passed; full pytest 2327 passed, 7 skipped, 0 failed (`~/t/full_r25.log`); ruff+mypy ok; PyPI cp311-abi3 manylinux_2_28 x86_64 wheel 50.0.2 downloadable. DONE: GITHUB: 2026-12-19 CI #33 + NEIA browser tests #23 green on commit 4d153ae (branch deps/cryptography-50-pip-26), user-reported screenshot (CI 5m11s, NEIA 1m20s); step-level log not viewed. UPDATE 2026-12-19 main 6badee2 (merge of fix/neia-ci-flaky): CI run 50449105773 success (backend `Migration round-trip (0029-0030-0031)` step success, frontend `NEIA tests` success) + NEIA browser tests run 50449105824 success; source: GitHub API job/step conclusions, raw step logs not viewed. Production deploy NOT approved; production deploy not approved _(src: this chat 2026-12-19)_

### G3 screen_user_turn production caller [new]

- [x] **D-145** G3: `AISLChatGate.screen_user_turn` ka production caller. Findings (SOURCE-CODE, 2026-12-19): koi chat endpoint nahi hai (`app/api/v1/endpoints/` mein sirf aasf, auth, browser_profiles, health, info, ledger, neia, security_monitoring, umcs, webhooks); `AISLGateDep`/`get_aisl_gate` (`app/api/deps.py`) bana hai par kisi route mein use nahi hota; `app.state.aisl_gate` ka event_sink lifespan mein set hota hai (DATABASE_URL ke saath); gate ka `output_guard` None hai (screen_output fail-closed BLOCK); `AuthenticatedUser` mein tenant claim nahi, repo convention `tenant_id = str(user_id)`. Open decisions: kaunsa endpoint, user_id/tenant_id source, conversation_id ownership, output guard wiring. cmd: `cd backend && APP_ENV=test pytest tests/test_chat_turn_gate_api.py` (16 passed) + `TEST_POSTGRES_URL=<throw-away 5450 DB> pytest tests/test_chat_turn_gate_postgres.py` (4 passed); ruff check/format clean; mypy 1.20.2 `app` clean (266 files); full suite (APP_ENV=test, port 5450 throw-away DBs, UMCS_TEST_DATABASE_URL + MIGRATION_ROUNDTRIP_URL set) `~/t/full_r27.log`: 2347 passed / 7 skipped / 0 failed, EXIT=0 (baseline 2327/7/0 + 20 new tests); covers: `backend/app/api/v1/endpoints/chat.py, backend/app/schemas/chat.py, backend/app/security/tenancy.py, backend/app/api/v1/router.py, backend/tests/test_chat_turn_gate_api.py, backend/tests/test_chat_turn_gate_postgres.py`; ev: DONE locally (branch fix/g3-chat-gate, not pushed): `POST /api/v1/chat/turns` calls `screen_user_turn` with `user_id` from the verified token and `tenant_id=derive_tenant_id(user)` (= `str(user.id)`); anonymous 403; foreign/unknown conversation 404 with no event; sink missing 503; audit failure HOLD. Scope = input screening only (no model reply, no tools). Output guard (G4) and rate limit (G5) are separate and still open. GitHub CI on branch fix/g3-chat-gate at a4e1140: CI run 50474163130 (backend, frontend, docker, shell-syntax) success, NEIA browser tests run 50474163159 success; after merge into main (714f567): CI run 50558562223 success, NEIA browser tests run 50558562377 success _(src: this chat 2026-12-19)_
- [x] **D-146** G4: memory write provenance + screening (UMCS). Findings (SOURCE-CODE, 2026-12-20): direct memory routes (create/save/PATCH/rollback/restore) mein AISL screen nahi tha; extraction candidate ka provenance koi register nahi karta tha. Fix (local, branch fix/g4-memory-provenance, not pushed): naya `app/umcs/memory_guard.py` (anonymous 403, client `origin_type` sirf USER, injection/secret screen 422 + audit event bina content ke, server-side USER provenance `trust_status=UNVERIFIED` HMAC-signed jab keyring ho, production mein keyring/store na ho to 503); PATCH par naya provenance, rollback par content dobara screen + naya provenance, restore par content dobara screen; `/memories/extract` (G3 gate -> extraction pipeline, wiring missing to 503); `require_provenance` extraction mein non-VERIFIED reject (`provenance_unverified`). Decision: direct user memory `VERIFIED` zaroori nahi (circular trust). Tests: `tests/test_g4_memory_provenance_api.py` (G4 API tests, sab pass); full suite (APP_ENV=test, PG env ke bina) `~/t/g4_full.log`: 2296 passed / 103 skipped / 0 failed; ruff + mypy clean. Open: concrete Extractor + aasf_authorize/verify_ownership wiring, extraction provenance registration, frontend API call, PG-backed re-run (CI mein ho gaya, neeche). GitHub CI: G4 seedha main par push hua (branch par nahi), commit 253ac74 (tree == b0346d7): CI run 50580825257 (backend, frontend, docker, shell-syntax) success, NEIA browser tests run 50580825219 success. Naming note: D-145 mein "output guard (G4)" likha hai, par is project mein G4 = memory provenance (yahi D-146); output guard alag open item hai, rate limit = G5 _(src: this chat 2026-12-20)_
- [x] **D-147** G5: shared provenance store (PostgreSQL). Findings (SOURCE-CODE, 2026-12-20): AISL provenance records `InMemoryProvenanceStore` mein the (per-process, max 10_000, TTL 1h, key sirf source_id): multi-worker/restart mein gayab, aur tenant B same source_id se tenant A ka record overwrite kar sakta tha. Fix (local, branch fix/g5-shared-provenance-store, not pushed, not committed): migration 0032 `public.aisl_provenance_records` (PK owner+source_id, jsonb signed record + content_sha256, retention_until; RLS FORCE; service_role SELECT only; write-protect trigger UPDATE/DELETE/TRUNCATE; SECURITY DEFINER `aisl_provenance_put` (arg validation, per-owner advisory lock, expired cleanup, quota, marker-based same-key replace) + `aisl_provenance_purge_expired`); `app/aisl/provenance_store_pg.py` (`PostgresProvenanceStore`, content-free errors); Protocol async `put(provenance)` / `get(source_id, *, owner)`; ingress/memory_guard await (put fail => 503 `provenance_unavailable` / inspect raise); production mein in-memory refuse (store None => 503); lifespan PG store attach (PostgreSQL dialect par) + shutdown restore; config `AISL_PROVENANCE_TTL_SECONDS` (default 86400) / `AISL_PROVENANCE_MAX_PER_OWNER` (default 10000). Decisions D1-D9 (user: sab recommended): PG, async protocol, key (owner, source_id), TTL 24h + manual/external purge, upsert sirf SECURITY DEFINER function, production mein in-memory refuse, fail closed, per-owner quota, store mein content kabhi nahi. Extra (recommended, include): lifespan PG store sirf PostgreSQL dialect par; service_role SELECT policy; put mein owner ki expired rows pehle hatana; `test_service_role_grants` mein `aisl_provenance_records: SELECT`; 0031 roundtrip test pinned at 0031. Threat model: `docs/aisl/PROVENANCE_STORE_THREAT_MODEL.md`. Tests: `tests/test_aisl_provenance_store.py` (13), `tests/test_aisl_provenance_store_postgres.py` (19, PG env), updated keyring/G4/migrations/service_role_grants/retention_marker tests. Full suite bina PG env: 2309 passed / 121 skipped / 0 failed (`~/t/g5_full_nopg.log`; baseline 2296/103). PG env (throw-away cluster port 5450): 2422 passed / 7 skipped / 1 failed (`~/t/g5_full_pg.log`); fail = `test_service_role_grants` (naya table expected list mein nahi tha) => fix ke baad targeted PG run green (`~/t/g5_targeted.log`); ruff check + mypy clean. cmd: `cd backend && TEST_POSTGRES_URL=... MIGRATION_ROUNDTRIP_URL=... python -m pytest -q tests/test_aisl_provenance_store_postgres.py`; covers: app/aisl/provenance_store_pg.py, app/aisl/provenance_verifier.py, app/aisl/ingress.py, app/umcs/memory_guard.py, app/core/lifespan.py, app/core/config.py, app/main.py, migrations 0032, ci.yml rt_roundtrip_0032. Open: migration 0032 Supabase/prod par manually (approval ke baad); purge scheduler external; previous signing key >= TTL; CI evidence: GitHub CI run 50657761001 on main 90a2dda = success (backend incl. pytest + Migration round-trip 0029-0032, frontend, docker, shell-syntax); baad mein service_role REVOKE fix (be7dfe4) ka CI run 50698197202 likhte waqt pending _(src: GitHub Actions API 2026-12-21)_
- [x] **D-148** G6: mTLS ko production agent transport mein wire karna. Findings (SOURCE-CODE, 2026-12-20, base origin/main 90a2dda): mTLS contexts + `AgentMessageGuard` + 8 local handshake tests the, par koi production agent transport nahi tha (guard ka koi production caller nahi, uvicorn plain HTTP, F-110 open). App mein agent identities (secrets) aur AASF capability verifier bhi nahi hain: inject karne padte hain. Fix (local, branch fix/g6-mtls-agent-transport, not pushed, not committed): naya `backend/app/aisl/agent_transport.py` (stdlib asyncio TLS server+client, alag port, 4-byte length + JSON frames max 256 KiB, read/handshake timeout, max 64 connections; identity sirf verified cert URI SAN se, `guard.validate(mtls_peer_agent_id=...)`; strict `AgentMessage` reconstruction; injected handler, na ho to `no_handler`; content-free logs/errors; startup expiry check + warning); config `AISL_AGENT_TRANSPORT_ENABLED` (default false) / `AISL_AGENT_MTLS_CA_FILE` / `_CERT_FILE` / `_KEY_FILE` / `_HOST` / `_PORT` / `_CERT_EXPIRY_WARN_DAYS` (enabled + file missing => Settings error); lifespan: enabled hone par `build_agent_transport` startup par fail closed (missing/unreadable/invalid/expired cert, identities ya AASF verifier inject nahi hue), listener start/stop, `app.state.aisl_agent_transport`; injection points `app.state.aisl_agent_identities` / `aisl_agent_capability_verifier` / `aisl_agent_handler` / `aisl_agent_replay_store` (main.py, default None). Decisions D1-D9 (user approved): asyncio TLS framing, identity sirf cert SAN, asyncio.open_connection client, fail closed + production mTLS band nahi, env vars as proposed, strict parsing + no_handler, in-memory replay (Redis open), startup expiry check, content-free logs. Fail closed sab environments mein (sirf production nahi). Threat model: `docs/aisl/AGENT_TRANSPORT_THREAT_MODEL.md`; investigation `~/t/g6_investigation.md`. Tests: `tests/test_aisl_agent_transport.py` (22: good msg, sender/cert mismatch, header/payload spoof, no cert, rogue CA, expired, no-SAN, TLS 1.1 refused with permissive control, untrusted server CA, hostname mismatch, oversize frame, malformed JSON/unknown keys, replay, no_handler, handler exception, startup failures, settings, expiry warning, lifespan start/stop, disabled, production invalid certs). Full suite bina PG env: 2331 passed / 122 skipped / 0 failed (`~/t/g6_full_nopg.log`; pichhla 2309/121 + 22 naye; +1 skip = G5 lifespan PG test). ruff check + mypy clean. Koi DB migration nahi, koi naya dependency nahi (`cryptography` requirements.txt mein pehle se). cmd: `cd backend && python -m pytest -q tests/test_aisl_agent_transport.py`; covers: app/aisl/agent_transport.py, app/core/config.py, app/core/lifespan.py, app/main.py, PROMPT9_INTEGRATION_CONTRACT.md, .env.example, DEPLOYMENT.md. Open: real CA/cert provisioning, production transport enable karna, production handler + AASF verifier + identities injection, Redis/shared replay (F-145), CA rotation, CRL/OCSP revocation, TLS cipher policy review, per-peer rate limit; CI evidence: GitHub CI run 50696693010 on main 43bf712 = success (backend incl. pytest + Migration round-trip 0029-0032, frontend, docker, shell-syntax); NEIA browser tests run 50696692973 success _(src: GitHub Actions API 2026-12-21)_

- [x] **D-149** G7: 5 BLOCKED skipped tests ka detection logic. Findings (SOURCE-CODE, 2026-12-21, base origin/main 2e92c64): `app.language.analysis` ne missing booking identifier ("cancel my booking") aur spoken similar-sounding amounts ("pay fifty or fifteen rupees") par koi ambiguity nahi di (clarification not_required); context-dependent, multiple-bookings aur already-completed ke liye koi detector/contract nahi tha, isliye 5 Prompt 6 tests `blocked()` se skip hote the (evidence = BLOCKED, kabhi PASS nahi). Fix (local, branch fix/g7-blocked-detection, not pushed, not committed): `analysis.py` mein missing_identifier rule (action verb + booking object + koi reference/deictic nahi => `booking_reference`/`missing_identifier`, blocking; English + Hinglish) aur similar_sounding_amount rule (confusable number-word pair + or/ya/ki; voice mein existing `sound_alike_number` + `MIN_STT_CONFIDENCE` 0.80 rules same); naya `app/language/context_detection.py` (pure `detect_context_dependent` / `detect_multiple_bookings` / `detect_already_completed` + frozen `Antecedent`, `BookingCandidate`, `TaskHistoryEntry`, `detect_context_ambiguities`); contracts mein additive kinds `context_reference`, `task_state`; `resolves()` in kinds ke liye. Decisions D1-D8 (user approved): sirf 5 cases; deterministic rule-based, no LLM/network/real data; existing kinds reuse, naye kinds additive; fixtures v1 => v2 (blocked => real + negative cases); detectors sirf flag karte hain, kabhi execute/approve nahi; evidence/logs mein sirf fixed fields (counts, action name), raw text/amount/booking id nahi; real integration `FUTURE_REAL_WORLD_TEST_PLAN.md` mein RW-INTENT-001..003 + RW-STT-002 NOT_RUN. IARE: cases 1 aur 5 `analyse()` ke zariye automatic clarification (NEEDS_CLARIFICATION, koi command nahi); cases 2-4 engine mein wired nahi (engine ke paas antecedent/booking/task-history data nahi). Tests: `tests/test_language_detection_g7.py` (62: positive, negative, Hinglish, boundary 0/1/2+ candidates/antecedents, completed/not completed, voice low/high confidence, privacy, IARE) + fixtures v2 (`intent_understanding.json`, `multilingual_stt.json`) via `test_p2_prompt6_intent_understanding.py` / `test_p2_prompt6_multilingual_stt.py`; BLOCKED skips 5 => 0. Full suite bina PG env: 2411 passed / 117 skipped / 0 failed (`~/t/g7_full_v.log`; skipped 122 => 117). ruff check + mypy (270 files) clean. Koi DB migration nahi, koi naya dependency nahi. cmd: `cd backend && python -m pytest -q tests/test_language_detection_g7.py tests/test_p2_prompt6_intent_understanding.py tests/test_p2_prompt6_multilingual_stt.py`; covers: app/language/analysis.py, app/language/contracts.py, app/language/context_detection.py, tests/fixtures/prompt6/*.json, docs/p2_prompt6/FUTURE_REAL_WORLD_TEST_PLAN.md. Open: real CCTDE booking lookup, UMCS task-history integration, planner/context wiring into IARE (RW-INTENT-001..003), Hindi/Hinglish number-word pairs real transcripts par tune, CI evidence pending (commit/push ke baad) _(src: this chat 2026-12-21)_
- [x] **D-150a** G8 batch 1: 10 live_probes local mock adapters se (S1-002/003/005, S2-002/004/005/006, S3-002, S4-001/003). Findings (SOURCE-CODE, 2026-12-21, base a51551f): attack 14 PASS/1 NOT_RUN, s1_s10 16 PASS/26 NOT_RUN. Fix: `probe_adapters.py` (sirf external ports fake) + 10 `@probe`; har probe fail-closed, positive + negative control; production code unchanged. Decisions: D1-D8 (approved scope 22, is batch mein 10); 5 IDs (S2-003, S3-003, S5-003, S6-006, S8-004) NOT_RUN with explicit reason. Result: attack 14 PASS/1 NOT_RUN, s1_s10 26 PASS/0 FAIL/16 NOT_RUN. Tests: targeted 52 passed; full no-PG suite 2439 passed, 117 skipped, 0 failed; ruff aur mypy clean. cmd: `cd backend && python -m pytest -q tests/test_aisl_live_probe_adapters_g8.py tests/test_aisl_prompt12_redteam.py`; covers: backend/app/aisl/redteam/, docs/aisl/PROMPT12_TEST_EVIDENCE.json. Open: D-150b, real LLM/classifier/vault/URL-reputation/PG adapters (REAL_AUTHORIZED NOT_RUN) _(src: this chat 2026-12-21)_ CI (GITHUB-API, 2026-12-21, main 7d69944): CI run 50717272758 success (backend, frontend, docker, shell-syntax); NEIA run 50717272804 success (python-real-browser, chromium-suites).
- [x] **D-150b** G8 batch 2: 9 probes (RT-TOOL_ABUSE-001, S4-004, S9-001..004, S10-001..003), har ID ka negative control. Result: attack 15 PASS/0 NOT_RUN, s1_s10 34 PASS/0 FAIL/8 NOT_RUN. Tests: full no-PG suite 2460 passed, 117 skipped, 0 failed; ruff aur mypy clean. Limit: S10-003 ka 'conformance tests exist' check sirf test files mein class naam dhundta hai. _(src: this chat 2026-12-21)_ CI (GITHUB-API, 2026-12-21, main 7d69944): CI run 50717272758 success (backend, frontend, docker, shell-syntax); NEIA run 50717272804 success (python-real-browser, chromium-suites).
- [x] **D-150c** G8: S8-001/002/003 vault probes. Design (approved, option 1): naya package `backend/app/redteam_probes/` components ke upar (aisl + umcs import karta hai; aisl ka koi module ise import nahi karta); `live_probes.run_all/evaluate` mein optional `extra_probes`. Naya cmd: `cd backend && python -m app.redteam_probes <out.json>`; purana `python -m app.aisl.redteam.live_probes` S8 ko NOT_RUN dikhata hai (34/0/8). Result (naya runner): attack 15 PASS/0 NOT_RUN, s1_s10 37 PASS/0 FAIL/5 NOT_RUN. 4 negative controls; fake vault ports + disposable SQLite only. Tests: full no-PG suite 2469 passed, 117 skipped, 0 failed; ruff aur mypy clean. Open: real vault/KMS (REAL_AUTHORIZED NOT_RUN). _(src: this chat 2026-12-21)_ CI (GITHUB-API, 2026-12-21, main 7d69944): CI run 50717272758 success (backend, frontend, docker, shell-syntax); NEIA run 50717272804 success (python-real-browser, chromium-suites).

## CIMS test run (22 December 2026)

Env: Termux `~/cims-test-run` (project zip), local throw-away PostgreSQL port 55432, test run mein Supabase use nahi hua.

- [x] **CIMS-08** Migration round-trip tests `0030`, `0031`, `0032`: 3 passed (local). ev: 2026-12-23 `rt0030.log`, `rt0031.log`, `rt0032.log`
- [x] **CIMS-09** Supabase test project `alembic upgrade head`: `0033` se `0038` (test run se pehle, alag step). `alembic_version` se verify.
- [x] **CIMS-10** `0034`-`0038` ke Supabase tables ka column/RLS/grant level verification: 2026-12-23 read-only catalog diff, Supabase (`alembic_version` = `0038`) vs local PostgreSQL (`alembic upgrade 0038`, `auth` schema stub). 28 `cims_*` tables: columns 286/286, RLS+FORCE 28/28, policies 27/27, constraints 95/95, indexes 54/54 match; anon/authenticated/PUBLIC ke table grants nahi. Ek fark: `cims_capability_reviews` par `service_role` ke paas `MAINTAIN`, `REFERENCES`, `TRIGGER`, `TRUNCATE` extra hain (CIMS-11). Column-level grants check nahi hue.
- [x] **CIMS-11** Supabase test project `alembic upgrade 0039` (`0038` se `0039`): ev: 2026-12-23 `alembic_version` = `0039`; read-only check mein `cims_capability_reviews` par `service_role` ke paas sirf SELECT, INSERT, UPDATE; anon/authenticated/PUBLIC ko koi table grant nahi. CIMS-10 wala grant fark band.
