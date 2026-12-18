# CALLISTO ECHO — Prompt 9/9 Manual Security & Pilot Checklist

**Current decision: B — NOT READY FOR PILOT.**  

**Evidence note (8 December 2026):** The 510 passed / 6 skipped result comes from a local Termux run (Android arm64, Python 3.13), run in `backend/` with `pytest -q`. The 6 skips are `tests/test_rls_postgres.py` (`TEST_POSTGRES_URL` not set). No code was changed. Release decision remains **B — NOT READY FOR PILOT**.

**Evidence note 2 (8 December 2026):** A second local Termux run used a throw-away local PostgreSQL 18.2 (`TEST_POSTGRES_URL` set to a local `rls_test` database): `tests/test_rls_postgres.py` gave 6 passed, and the full backend suite gave 516 passed, 0 skipped, 2 warnings. This is local PostgreSQL only, not Supabase. `mypy app` (mypy 1.20.2; 2.x crashes on Termux) reports 63 type errors in 13 files, typing-only with no functional errors confirmed, so it stays pending.

**Evidence note 3 (8 December 2026):** Migration chain `0001` to `0009` was applied to a staging Supabase project via `alembic upgrade head` (`alembic current` = `0009 (head)`, JWKS mode). In the SQL Editor: RLS is enabled on all 29 `public` tables (only `alembic_version` is off); `SET LOCAL ROLE authenticated` works; an INSERT into `aasf_authorization_grants` as `authenticated` without the `app.aasf_internal_write` marker was denied (42501), and with the marker it passed RLS (stopped only at the foreign key, 23503, for a fake user ID). This is SQL-level evidence; a real REST call with a real user JWT is still pending.

**Evidence note 4 (8 December 2026):** REST write-denial check on staging Supabase with a real user JWT (test user, password login): `POST /rest/v1/aasf_authorization_grants` returned HTTP 403 with `proxy-status: PostgREST; error=42501` (denied), while `GET /rest/v1/aasf_authorization_grants?select=id` returned HTTP 200 with an empty list (own-row read allowed). Only `aasf_authorization_grants` was tested over REST; the other marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`) were not individually tested over REST. Source: local Termux `curl` run.

**Evidence note 5 (8 December 2026):** The REST write-denial check was repeated on staging Supabase with the same real user JWT for the five remaining marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`). Each direct POST returned HTTP 403 with code 42501 (new row violates row-level security policy). Together with Evidence note 4, REST write-denial is verified on all six tables changed by migration `0009`. Source: local Termux run.

**Evidence note 6 (8 December 2026):** A one-off concurrency script (not part of the repository) was run in Termux against the throw-away local PostgreSQL 18.2 (`rls_test`, migrations to `0009`, sessions running as the `authenticated` role under RLS, 10 parallel sessions per case): (1) the same action recorded concurrently produced 1 ledger row and 9 `DuplicateAction`; (2) the same `INTENDED` to `SENT` transition had exactly 1 winner and 9 stale refusals; (3) `claim_execution` on one authorized intent succeeded exactly once. All three passed. Not covered: concurrent approval consumption, standing-approval `max_uses` under concurrency, crash/restart recovery and provider-timeout cases.

**Evidence note 7 (8 December 2026):** A second one-off script (not part of the repository) ran in Termux against the throw-away local PostgreSQL 18.2 (`rls_test`, migrations to `0009`, sessions as `authenticated` under RLS, 10 parallel sessions): (A) concurrent consumption of one single-use approval had exactly 1 winner, final status `CONSUMED`, no reuse afterwards; (B) a standing approval with `max_uses=3` was consumed exactly 3 times with `used_count=3`; (C) two real child processes were killed with `os._exit(137)`, one right after `INTENDED` and one right after `SENT`; after restart the `SENT` row was verified once and moved to `CONFIRMED` without resending, the `INTENDED` row blocked a blind retry, and a `CONFIRMED` action could not be recorded again; (D) a provider timeout moved a `SENT` row to `UNKNOWN` (twice), a retry was blocked, and a later successful verification moved it to `CONFIRMED`. All 8 checks passed. Scope: ledger and approval store only, not the full gateway or any real provider; standing-approval account/amount/currency/expiry/revocation under concurrency were not tested.

**Evidence note 8 (8 December 2026):** (a) Migration downgrade/upgrade on the throw-away local PostgreSQL 18.2 (`rls_test`, with `DATABASE_URL` explicitly overridden after confirming the override reached the local server): the first `alembic downgrade base` FAILED because migration `0007` dropped function `deny_security_audit_events_mutation()` before the dependent trigger `security_audit_events_append_only` (the transaction rolled back; database stayed at `0009`). Fixed by adding a `DROP TRIGGER IF EXISTS security_audit_events_append_only ON security_audit_events` line before the function drop in the `0007` `downgrade()` only (upgrade path and the staging database are unaffected). After the fix, `downgrade base` to the baseline and `upgrade head` back to `0009 (head)` both succeeded. (b) On staging Supabase the notification type registry contains exactly five rows, all `enabled` with `maximum_priority = P0`: `ACCOUNT_SECURITY_CHANGE`, `APPROVAL_REQUIRED`, `REAUTH_REQUIRED`, `SECURITY_CRITICAL`, `STANDING_APPROVAL_REQUIRED`. Source: local Termux run and Supabase SQL Editor.

Use this checklist with `PROMPT9_FINAL_SECURITY_READINESS.md`. A checked item means evidence exists in the reviewed repository or local test run; it does not imply production integration unless explicitly stated.

## A. Before running validation

- [ ] Use a disposable staging environment; never run destructive tests against production accounts.
- [x] Install `backend/requirements-dev.txt` including `aiosqlite`, `asyncpg`, `pytest`, `ruff`, and `mypy` (done in Termux; mypy pinned to 1.20.2 locally because 2.x crashes on Termux).
- [x] Provision isolated PostgreSQL and set `TEST_POSTGRES_URL` to a dedicated test database (local throw-away PostgreSQL 18.2, database `rls_test`).
- [x] Apply all Alembic migrations through revision `0009` to an empty test database and verify upgrade/downgrade (local PostgreSQL 18.2; downgrade needed a fix in migration `0007`, see Evidence note 8).
- [x] Configure test Supabase project and test-only credentials (staging project, publishable key only, JWKS mode; `service_role` key not used).
- [ ] Configure native browser test devices/OS keychain without real user sessions.
- [ ] Configure AISL, NEIA, WORE, SREM, CIMS, UMCS/KMS and provider sandboxes using test credentials only.
- [ ] Do not configure a production INR high-value threshold until formally supplied/versioned by the product owner.

## B. Repository changes from Prompt 9

- [x] Inspect uploaded project and Prompt 8 hardened implementation.
- [x] Review AASF PDP, approvals, signing, flow catalog, session monitor, ledger, payment boundary, Sensitive Vault contract, RLS and notification security contracts.
- [x] Fix execution race: claim intent before consuming single-use approval.
- [x] Add regression test: losing concurrent claim does not consume approval.
- [x] Add regression test: failed approval consumption blocks before external send.
- [x] Harden deterministic AISL content screening and add injection corpus tests.
- [x] Harden Razorpay future webhook contract and add pure-contract tests; no payment route enabled.
- [x] Add migration 0009 backend-only marker guard for AASF grants, approvals and both ledgers.
- [x] Add final security readiness architecture/report with all requested diagrams/matrices.
- [x] Add Prompt 9 manual checklist.
- [x] Re-run complete suite with missing database drivers installed (done: 510 passed, 6 skipped).
- [x] Live PostgreSQL concurrency: ledger create/move and intent claim, 10 parallel sessions each, all single-winner (local PostgreSQL 18.2, see Evidence note 6).
- [x] Concurrent approval consumption (1 winner) and standing-approval `max_uses` under concurrency (exactly 3 uses): local PostgreSQL 18.2 (see Evidence note 7).
- [x] Crash/restart recovery and provider-timeout behaviour at ledger level: local PostgreSQL 18.2 (see Evidence note 7).
- [ ] Full-gateway crash/timeout tests with a real provider and WORE durable checkpoints: not run.
- [ ] Run frontend tests, typecheck, lint and production build.

## C. Authentication and user isolation

- [x] Supabase JWT/JWKS verifier exists.
- [x] API endpoints derive identity from verified auth context, not client-supplied user ID.
- [x] Ownership guards and user-scoped models exist.
- [ ] Test two distinct users against every user-owned table in live PostgreSQL.
- [ ] Test direct REST/API attempts with forged IDs and foreign resource IDs.
- [ ] Verify RLS under actual authenticated role and service-role constraints.
- [ ] Verify service-role secrets never enter frontend bundle, logs or LLM context.
- [ ] Verify memory, audit, browser profile and Sensitive Vault cross-user isolation.

## D. Local Browser and session security

- [x] Server-side browser profile lifecycle and site-domain policy exist.
- [x] Session health monitor distinguishes ACTIVE / EXPIRED / UNKNOWN.
- [x] OTP, CAPTCHA, network failure, maintenance and outage are not treated as proof of expiry.
- [x] Recovery blockers require fresh session, account/site verification, checkpoint, external-state check and fresh authorization.
- [ ] Verify OS-protected storage (Keychain/DPAPI/Secret Service or equivalent) on each supported OS.
- [ ] Verify local profile separation by user and site.
- [ ] Verify restart persistence, logout, deletion, revocation and secure wipe.
- [ ] Search device logs, crash dumps, telemetry and LLM context for cookies/tokens/passwords.
- [ ] Verify no automatic password-based third-party re-login.
- [ ] Validate per-site session adapters against real staging accounts, including SSO redirect behavior.
- [ ] Test expiry during navigation and immediately after external submission.
- [ ] Verify browser runtime cannot call executor outside AASF gateway.

## E. Authorization and approvals

- [x] AASF is the single PDP in backend code.
- [x] Unknown action/flow combinations fail closed or require human approval.
- [x] Approval signatures bind user, run, step, action, target, parameters, nonce and expiry.
- [x] Changed parameters, invalid signature, expired/reused nonce and wrong owner are rejected by code/tests.
- [x] Own-product UI target guard exists.
- [x] Prompt 9 approval-consumption race fix and regression tests pass locally.
- [x] Migration 0009 adds backend-marker-only RLS policies for AASF and shared action-ledger writes; live Supabase enforcement remains unverified.
- [x] Apply migration 0009 and verify direct authenticated REST INSERT is denied for grants, approvals, standing approvals, intents, legacy approvals and ledger rows (staging Supabase, real user JWT; Evidence notes 3-5).
- [ ] Verify direct authenticated REST UPDATE is denied on those tables (needs backend-created rows; not yet run).
- [ ] Verify backend AAL2 approval/grant flows still work after migration 0009 in staging.
- [ ] Verify browser agent cannot access/click/forge trusted approval UI in native runtime.
- [ ] Verify UI displays canonical action, target, amount, currency, beneficiary, parameters and expiry.
- [ ] Verify fresh user interaction and server-side signing in staging.
- [ ] Verify standing approval cannot cover mandatory, HIGH or CRITICAL actions.
- [ ] Verify standing approval exact account/target/action/amount/currency, expiry, max uses and revocation under concurrency.
- [ ] Verify every tool/executor path requires AASF permit.

## F. Action Intent Ledger and recovery

- [x] Intent state machine and database store exist.
- [x] Intent is recorded before external action.
- [x] SENT/UNKNOWN outcomes reconcile through a verifier; no blind retry.
- [x] WORE run/step linkage fields exist.
- [x] Verify concurrent claims and unique indexes on live PostgreSQL (local PostgreSQL 18.2 only; see Evidence note 6).
- [x] Crash process after INTENDED, after SENT and before confirmation; restart and reconcile (real process kill on local PostgreSQL 18.2; ledger level only, see Evidence note 7).
- [x] Simulate provider timeout after submission and confirm UNKNOWN blocks retry (ledger level on local PostgreSQL 18.2, see Evidence note 7).
- [ ] Verify no action repeats after user cancellation or partial execution.
- [ ] Integrate WORE durable checkpoints and prove safe resume only for pending steps.

## G. Prompt injection / AISL

- [x] AISL signal contract and local heuristic scanner exist.
- [x] AASF blocks threat-positive signals and missing provenance for untrusted content.
- [ ] Run malicious content corpus across visible text, hidden DOM, attributes, product descriptions, search results, files, emails and API responses.
- [ ] Verify AISL signal provenance and policy version are authenticated and tamper-resistant.
- [ ] Verify no external content can set trusted policy fields or approval evidence.
- [ ] Verify every blocked signal creates a user-scoped audit event.
- [ ] Do not claim full protection from all prompt injection attacks.

## H. Payment and threshold

- [x] MVP backend blocks direct payment execution.
- [x] Razorpay helper verifies HMAC and defines safe status transitions.
- [x] High-value quote calculation uses integer minor units and fails closed without trusted policy/quote.
- [ ] Verify merchant-page payment handoff with provider sandbox; do not perform real transactions.
- [ ] Verify amount, currency, beneficiary and reference equality against approved parameters.
- [ ] Verify webhook signature against raw body and reject invalid signatures.
- [ ] Implement database unique event ID and test duplicate/out-of-order webhooks.
- [ ] Test timeout, pending, failed, success, unknown, reversal and reconciliation in sandbox.
- [ ] Obtain production INR threshold, currency, effective date and policy version from authorized owner.
- [ ] Until threshold is supplied, require human approval for threshold-controlled actions.

## I. Sensitive records and 30-minute verification

- [x] Backend challenge/verification logic is user/session-bound and absolute 30 minutes.
- [x] Sensitive Vault interface specifies KMS encryption, owner scope, audit and deletion controls.
- [ ] Re-run database-backed OTP tests after installing `aiosqlite`.
- [ ] Test invalid, expired, replayed OTP and five-attempt lockout.
- [ ] Test multiple reads do not extend 30-minute window.
- [ ] Test logout/session revocation invalidates verification.
- [ ] Integrate UMCS object store + KMS/HSM; verify key rotation and deletion.
- [ ] Verify SECRET content never appears in normal memory/vector retrieval or LLM context.

## J. Notifications, audit, admin, backup and privacy

- [x] AASF notification request/outbox contracts and Prompt 8 D44/D49 rules exist.
- [x] Notification delivery feedback is informational only in contract/tests.
- [x] Admin, consent, privacy lifecycle and backup security models/contracts exist.
- [ ] Integrate SREM and test no duplicate approval/reauth requests across WORE/BREM states.
- [ ] Test notification click, forged/replayed reference, expired/superseded approval and cancellation semantics.
- [ ] Verify D44 channel-disable and denied OS permission in actual push integration.
- [x] Verify D49 registry contains exactly five separately registered P0 types in deployed DB (staging Supabase, see Evidence note 8).
- [ ] Verify P0 FAILED_FINAL appears in audit without granting authority.
- [ ] Verify append-only audit semantics, access logging, retention, RLS and backend authorization in PostgreSQL.
- [ ] Integrate admin IdP/MFA, least privilege, separation of duties and emergency access.
- [ ] Verify admins cannot access all user private data by default.
- [ ] Integrate encrypted backups with separate key management; verify integrity and restore.
- [ ] Test consent withdrawal, export, deletion propagation, retention and backup expiry.
- [ ] Complete independent DPDP legal review; do not claim legal compliance before review.

## K. Five MVP end-to-end flows

Run each flow only in test/sandbox systems. Capture test ID, environment, procedure, expected/actual result, evidence and remaining issue for every scenario.

- [ ] Returns, Refunds & Claims: intent → policy → session → approval → ledger → external result → verification → notification → audit → recovery.
- [ ] Autonomous Cancellation: intent → policy → exact cancellation approval → ledger → provider result → refund state → verification → audit.
- [ ] Flight / Hotel / Train: search → quote refresh → exact booking approval → ledger → booking provider → ticket/booking verification → audit/recovery.
- [ ] Grocery Recording & Ordering: cart → quote/threshold → item/address approval → ledger → order provider → external verification → audit/recovery.
- [ ] Government Utility Complaints & Bills: bill fetch → amount/beneficiary verification → payment handoff or complaint approval → receipt/reference verification → audit/recovery.

## L. Final automated validation commands

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -q
ruff check app tests
mypy app
python -m compileall -q app tests
```

With a dedicated PostgreSQL test database:

```bash
TEST_POSTGRES_URL='postgresql+asyncpg://...' python -m pytest -q tests/test_rls_postgres.py
```

Frontend (from repository root, after `npm ci`):

```bash
npm test
npm run typecheck
npm run lint
npm run build
```

- [x] Filtered backend suite after Prompt 9 hardening: 419 passed, 1 deselected.
- [x] Focused Prompt 9/security regression set: 53 passed.
- [x] Python compileall: passed.
- [x] Full backend suite: 510 passed, 6 skipped (RLS tests need real PostgreSQL), after installing aiosqlite/asyncpg.
- [x] Full backend suite with local PostgreSQL: 516 passed, 0 skipped, 2 warnings (local Termux run, throw-away PostgreSQL 18.2, not Supabase).
- [x] `ruff check .`: 429 findings, none in production code and no functional errors confirmed (E501 348, I001 47, UP017 20, B023 5 tests-only, E401 3, E701 2, E702 2, B905 1 migration, F811 1 tests-only). Not clean, so not ticked. **[17 Dec 2026, Termux MCP: `ruff check .` in backend passed (ruff 0.15.19), supersedes the 429-findings note]**
- [ ] `mypy app`: pending. mypy 1.20.2 shows 63 type errors in 13 files (typing-only, no functional errors confirmed; mypy 2.x crashes on Termux).
- [x] Migration 0009 applied on staging Supabase (`0009 (head)`); RLS on for all tables; SQL-level write-denial verified (see Evidence note 3).
- [x] REST write-denial check with a real user JWT on `aasf_authorization_grants`: POST denied (403, 42501), own read allowed (200) (see Evidence note 4).
- [x] REST write-denial check on the other five marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`): all POST denied (403, 42501) (see Evidence note 5).
- [x] Live PostgreSQL RLS (`tests/test_rls_postgres.py`): 6 passed on a throw-away local PostgreSQL 18.2 (Termux). Not validated on Supabase; migration 0009 staging apply + REST write-denial check remain pending.
- [ ] Frontend tests/typecheck/lint/build: not run (`node_modules` absent).
- [ ] External integration and five-flow E2E: not run (services/runtimes absent).

## M. Release decision

- [x] Current decision recorded as **B — NOT READY FOR PILOT**.
- [x] Side-effecting flows remain disabled until mandatory controls pass.
- [ ] Reassess only after all mandatory boxes above are completed with evidence.
- [ ] Independent security review and product-owner approval before pilot enablement.
