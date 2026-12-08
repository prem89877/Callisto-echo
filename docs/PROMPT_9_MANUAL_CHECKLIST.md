# CALLISTO ECHO — Prompt 9/9 Manual Security & Pilot Checklist

**Current decision: B — NOT READY FOR PILOT.**  
Use this checklist with `PROMPT9_FINAL_SECURITY_READINESS.md`. A checked item means evidence exists in the reviewed repository or local test run; it does not imply production integration unless explicitly stated.

## A. Before running validation

- [ ] Use a disposable staging environment; never run destructive tests against production accounts.
- [ ] Install `backend/requirements-dev.txt` including `aiosqlite`, `asyncpg`, `pytest`, `ruff`, and `mypy`.
- [ ] Provision isolated PostgreSQL and set `TEST_POSTGRES_URL` to a dedicated test database.
- [ ] Apply all Alembic migrations to an empty test database and verify upgrade/downgrade.
- [ ] Configure test Supabase project and test-only credentials.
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
- [ ] Re-run complete suite with missing database drivers installed; latest local full run is blocked by missing `aiosqlite`/`asyncpg` and requires rerun after migration 0009.
- [ ] Run live PostgreSQL RLS and concurrency tests.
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
- [ ] Apply migration 0009 and verify direct authenticated REST INSERT/UPDATE is denied for grants, approvals, standing approvals and ledger rows.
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
- [ ] Verify concurrent claims and unique indexes on live PostgreSQL.
- [ ] Crash process after INTENDED, after SENT and before confirmation; restart and reconcile.
- [ ] Simulate provider timeout after submission and confirm UNKNOWN blocks retry.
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
- [ ] Verify D49 registry contains exactly five separately registered P0 types in deployed DB.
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
- [ ] Full backend suite: 450 passed, 44 failed, 16 errors, 6 skipped; DB-dependent failures/errors are blocked by missing `aiosqlite`/`asyncpg`; rerun after installing dependencies.
- [ ] Live PostgreSQL RLS: not validated (`TEST_POSTGRES_URL` absent).
- [ ] Frontend tests/typecheck/lint/build: not run (`node_modules` absent).
- [ ] External integration and five-flow E2E: not run (services/runtimes absent).

## M. Release decision

- [x] Current decision recorded as **B — NOT READY FOR PILOT**.
- [x] Side-effecting flows remain disabled until mandatory controls pass.
- [ ] Reassess only after all mandatory boxes above are completed with evidence.
- [ ] Independent security review and product-owner approval before pilot enablement.
