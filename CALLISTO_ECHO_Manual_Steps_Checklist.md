# CALLISTO ECHO — Manual Steps Checklist (AASF)

Part 1–6 ke repo documents aur code ke aadhar par · 8 December 2026 · Part 9 ke baad karne ke liye

## Abhi ki sthiti

Ab tak koi manual step nahi hua hai. Backend ka zyada hissa asli dependencies, database ya Supabase par kabhi chala hi nahi, isliye pehli baar chalane par errors aa sakte hain.

**Salah:** Step 1–3 abhi kar lein. Part 9 tak rukne par errors ek ke upar ek jud sakte hain aur fix karna mushkil hoga.

Neeche ke steps isi order mein karein.

## 1. Files aur backup

- [ ] Poore project ka backup lein ya Git commit karein.
- [ ] Har part ki zip order mein project root par extract karein.
- [ ] Part 5 ki main zip ke baad `callisto-echo-prompt5-fix.zip` extract karein (migration aur test ke do bug fix).
- [ ] Uske baad `callisto-echo-prompt6-updated.zip` extract karein.
- [ ] Confirm karein ki `.env` files Git mein commit nahi ho rahi.

## 2. Install

`backend` folder mein:

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Mac/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
```

Project root mein (lockfile mein `marked` missing hai, isliye pehli baar `npm ci` nahi, `npm install`):

```bash
npm install
```

## 3. Tests aur checks

- [ ] `backend` mein: `pytest -q`
- [ ] `backend` mein: `ruff check .` aur `mypy app`
- [ ] Root mein: `npm test`, `npm run typecheck`, `npm run lint`, `npm run build`
- [ ] Jo bhi fail ho, uska poora error save karke fix karwayein.

## 4. Supabase setup

- [ ] Pehle ek alag test/staging project banayein.
- [ ] Project URL, anon/publishable key aur database connection string copy karein.
- [ ] JWT Keys dekh kar `SUPABASE_JWT_MODE` set karein (`jwks` ya `legacy_secret`).
- [ ] MFA (TOTP) enable karein. Grant aur approval ke liye AAL2 chahiye.
- [ ] Email confirmation setting check karein.
- [ ] `service_role` key project mein kahin bhi na daalein.

## 5. backend/.env

`.env.example` ko `.env` naam se copy karein, phir ye bharein:

| Variable | Kya daalna hai |
| --- | --- |
| `DATABASE_URL` | `postgresql+asyncpg://...` (password ke special characters URL-encode karein) |
| `SUPABASE_URL` | Project URL |
| `SUPABASE_ANON_KEY` | Anon/publishable key |
| `SUPABASE_JWT_MODE` | `jwks` ya `legacy_secret` |
| `SUPABASE_JWT_SECRET` | Sirf `legacy_secret` mode mein |
| `APPROVAL_SIGNING_KEY` | Neeche wali command se bani key, line se `#` hata kar |
| `FRONTEND_URL` | Frontend ka exact URL, end mein `/` nahi |
| `CORS_ORIGINS` | Allowed frontend URLs |
| `AUTH_VERIFY_SESSION_REMOTE` | Production mein `true` par vichar karein |

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## 6. Database migration aur RLS test

- [ ] Staging par `backend` folder mein `alembic upgrade head` chalayein (Prompt 9 ke baad current head `0009` hai; Prompt 8 migrations `0007` → `0008`, phir Prompt 9 migration `0009`).
- [ ] Supabase mein check karein ki nayi tables par RLS on hai.
- [ ] Confirm karein ki database role `SET ROLE authenticated` kar sakta hai.
- [ ] RLS test sirf ek **throw-away local PostgreSQL** par chalayein. Ye `public` aur `auth` schema **delete** kar deta hai. Supabase ya asli data wale database ka URL kabhi na dein.

```bash
# Mac/Linux
TEST_POSTGRES_URL=postgresql+asyncpg://USER:PASSWORD@localhost:5432/rls_test pytest tests/test_rls_postgres.py
```

```powershell
# Windows PowerShell
$env:TEST_POSTGRES_URL="postgresql+asyncpg://USER:PASSWORD@localhost:5432/rls_test"
pytest tests/test_rls_postgres.py
```

## 7. Run aur verify

- [ ] `python run.py` se backend start karein.
- [ ] `/api/v1/health` aur `/api/v1/health/ready` check karein.
- [ ] Staging par ek grant, approval request, approve, reject aur revoke try karein.
- [ ] Staging par check karein: ledger row ko seedha `INTENDED` se `CONFIRMED` karne par database error de, aur same action do baar insert na ho.
- [ ] Docker use karna ho to image build aur run karke health check dekhein.

## 8. Aapke decisions (Part 1 review se)

- [ ] WORE, AISL, SREM, UMCS, Native Browser jaise modules kahan hain, ya banane hain?
- [ ] Action Intent Ledger ka owner AASF hoga ya WORE?
- [ ] Admin role kaise define hoga? Suggestion: sirf server-controlled `app_metadata`.

- [ ] Kya same order/booking alag run mein dobara allow ho? Abhi: confirm hone ke baad haan, pending/unknown hone par nahi.
- [ ] Ledger records kitne time tak rakhne hain? Abhi: account delete hone tak.

## 9. Ye sirf setup se poora nahi hoga (code likhna baaki)

Production se pehle inhe kisi part mein banwana zaroori hai:

- Frontend approval screen, aur frontend ka backend se connection
- WORE worker aur AISL provider (AISL ke bina `/decisions` 503 deta hai)
- Local Native Browser aur uski session security
- [x] Prompt 9 migration `0009` adds backend-marker-only RLS policies for AASF grants, approvals, standing approvals and action ledgers; **pending:** migration apply karke live Supabase REST denial verify karein
- Rate limiting
- Har provider ka outcome verifier (`app.state.ledger_verifier` aur gateway ka `actions`); iske bina external action block hote hain
- Crash ke baad `INTENDED`/`SENT` mein atki rows ka recovery job
- User ke manual payment ka ledger record aur status verification
- Ledger ke live database/API tests; migration `0009` ke baad direct user-token writes ka denial verify karein
- Razorpay: order, checkout, status fetch, webhook route, event ID storage, refund, reconciliation
- Approval system ke database aur API tests

## 10. Production se pehle

- [ ] Production ke liye alag signing key aur secrets, hosting ke secret manager mein
- [ ] `APP_ENV=production`, `DEBUG=false`, sirf HTTPS URLs, database par SSL
- [ ] Database backup lene ke baad hi migration
- [ ] Security review karwayein; abhi koi production certification nahi hai

## Razorpay (sirf production payment ke time, MVP mein nahi)

- [ ] Razorpay account, KYC aur test mode keys
- [ ] Key secret aur webhook secret sirf server ke secret manager mein; frontend, LLM, logs ya Git mein kabhi nahi
- [ ] Integration code banne ke baad sandbox mein payment, failure, duplicate webhook aur refund test
- [ ] UPI PIN, OTP, CVV kabhi collect ya store na karein

## Part 7–9 ke naye steps

Har part ke saath mujhse kahein ki is checklist mein naye manual steps jod doon.


## Prompt 8 — Notification Security, Audit Logging & Platform Privacy

Detailed manual verification is in `docs/PROMPT_8_MANUAL_CHECKLIST.md`. Complete that checklist before enabling production side effects. Prompt 8 migrations are `0007` and `0008`; Prompt 9 adds migration `0009`, which is the current head.

- [ ] Prompt 8's historical migration step: apply `0007` then `0008` after `0006`; Prompt 9 migration `0009` follows and is the current head.
- [ ] Verify AASF is the sole source for approval/re-authentication notification requests; SREM owns delivery and CIMS owns provider adapters.
- [ ] Verify AASF adds only safe, opaque notification payload fields; no passwords, OTPs, CVVs, tokens, cookies, credentials or execution parameters.
- [ ] Verify notification clicks and push quick actions cannot approve or execute; approval still goes through authenticated AASF flow.
- [ ] Verify Section 16.2A ownership, BREM AASF pre-check, controlled fallback, business-reference cancellation/supersession and Shared Job Runner integration with the external owners.
- [ ] Verify delivery feedback accepts only the six documented informational states and cannot affect authorization.
- [ ] Verify D44 push suppression and in-app eligibility; do not silently override preferences or automatically escalate.
- [ ] Verify D49 has exactly five separately registered P0-capable identifiers, including its own `ACCOUNT_SECURITY_CHANGE` row; unknown types default disabled.
- [ ] Verify append-only user audit, sequence validation, redaction, access logging and cross-user RLS denial. Confirm backend-only inserts use the transaction-local `app.aasf_internal_write` marker; never expose it to clients.
- [ ] Verify the fail-closed admin grant guard (`backend/app/security/admin_access.py`); production role-provider connection and periodic access review remain external gates.
- [ ] Verify backup manifest/restore contract (`backend/app/security/backup_security.py`); actual KMS/HSM integration and restore drills remain external gates.
- [ ] Verify fail-closed recovery/privacy contracts (`backend/app/security/privacy_lifecycle.py`) and append-only consent event service (`backend/app/security/consent.py`); actual identity/UMCS/storage propagation and DPDP legal review remain external gates.
- [ ] Keep every `[VALIDATE WITH AASF]` item unresolved until explicit owner sign-off; do not guess endpoint or status contracts.
- [ ] Run `cd backend && pytest -q tests/test_prompt8_notifications.py tests/test_prompt8_admin_privacy_backup.py`; then run the full backend suite and Ruff in the configured project environment. This editing environment verified 18 focused tests plus 3 migration-history/metadata/offline smoke tests; full DB tests require `aiosqlite`, `asyncpg` and disposable PostgreSQL.
- [x] Prompt 9 repository-level hardening implemented; external integrations and live validation remain pending.

### Prompt 8 hardening addendum (migration 0008)

- [ ] Confirm the outbox stores attempt timestamps, next-attempt scheduling, error code, quarantine reason/time, cancellation reason/time, acknowledgement and supersession.
- [ ] Confirm consent grant/withdrawal are separate append-only events; do not update an earlier consent row.
- [ ] Confirm audit records support execution/verification results, failure codes and owner-approved retention metadata.
- [ ] Confirm `FAILED_FINAL` delivery feedback is audited but never changes authorization or approval.
- [ ] Confirm unregistered notification types fail closed and expired notification references cannot be opened as actionable.
- [ ] Keep release on HOLD until SREM/CIMS/WORE/BREM/Shared Job Runner/admin provider/KMS/identity+UMCS/legal owners provide the missing integrations and sign-offs.


---

# Prompt 9/9 — Final Security Testing & Pilot Readiness Addendum

# CALLISTO ECHO — Prompt 9/9 Manual Security & Pilot Checklist

**Current decision: B — NOT READY FOR PILOT.**  
Use this checklist with `PROMPT9_FINAL_SECURITY_READINESS.md`. A checked item means evidence exists in the reviewed repository or local test run; it does not imply production integration unless explicitly stated.

## A. Before running validation

- [ ] Use a disposable staging environment; never run destructive tests against production accounts.
- [ ] Install `backend/requirements-dev.txt` including `aiosqlite`, `asyncpg`, `pytest`, `ruff`, and `mypy`.
- [ ] Provision isolated PostgreSQL and set `TEST_POSTGRES_URL` to a dedicated test database.
- [ ] Apply all Alembic migrations through revision `0009` to an empty test database and verify upgrade/downgrade.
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
- [x] Harden AISL heuristic screening and Razorpay future webhook contracts; no payment route enabled.
- [x] Add migration `0009` backend-marker-only RLS writes for AASF grants/approvals/standing approvals/action ledgers.
- [x] Add final security readiness architecture/report with all requested diagrams/matrices.
- [x] Add Prompt 9 manual checklist.
- [ ] Re-run complete suite with missing database drivers installed; current full suite is blocked by missing `aiosqlite`/`asyncpg`.
- [ ] Apply migration `0009` and run live PostgreSQL/Supabase RLS and concurrency tests, including direct REST write-denial checks.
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
- [x] Focused Prompt 9/security regression set: 54 passed.
- [ ] Full backend suite: 450 passed; 44 failures and 16 errors due missing `aiosqlite`/`asyncpg`; install drivers and rerun.
- [x] Python compileall: passed.
- [ ] Full backend suite: not validated in this environment (missing `aiosqlite`/`asyncpg`).
- [ ] Live PostgreSQL RLS: not validated (`TEST_POSTGRES_URL` absent).
- [ ] Frontend tests/typecheck/lint/build: not run (`node_modules` absent).
- [ ] External integration and five-flow E2E: not run (services/runtimes absent).

## M. Release decision

- [x] Current decision recorded as **B — NOT READY FOR PILOT**.
- [x] Side-effecting flows remain disabled until mandatory controls pass.
- [ ] Reassess only after all mandatory boxes above are completed with evidence.
- [ ] Independent security review and product-owner approval before pilot enablement.
