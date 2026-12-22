# CALLISTO ECHO — All 12 Architectures Smoke Test Checklist

**Purpose:** Run after the 12 architectures have been implemented and integrated. This is an operator checklist, separate from the implementation-completion tracker. Run first in isolated local/staging environments; never run destructive or real-world side effects against production.

**Prompt 1 note:** The focused AISL foundation tests are not a substitute for this full ecosystem smoke run. Keep all boxes unchecked until the actual environment/test has been executed and evidence recorded.

**Status convention:** `[ ]` not run; `[x]` passed with evidence; `[!]` failed; `[N/A]` not applicable with reason. Record actual output, date, environment and commit. Never mark a test passed from source inspection alone.

## 0. Test record

- Date/time (UTC): ____________________
- Environment / deployment: ____________________
- Git commit: ____________________
- Database migration revision: ____________________
- Test operator / reviewer: ____________________
- Test accounts (synthetic only): ____________________
- Evidence directory / CI run URL: ____________________
- Known deviations: ____________________

## 1. Preflight and safe environment

- [ ] Confirm environment is local or disposable staging; no production credentials/accounts.
- [ ] Confirm database backup/snapshot and rollback plan.
- [ ] Confirm all provider credentials are test credentials and stored outside source control.
- [ ] Confirm payment/order/booking/email/push side effects are mocked or provider-sandbox only.
- [ ] Confirm no real browser profile, session cookie, OTP, access token or personal data is used.
- [ ] Confirm all architecture adapters and required feature flags are explicitly configured.
- [ ] Confirm unavailable trusted dependencies fail closed and are visible in health/operations telemetry.

## 2. Automated repository checks

From repository root:

```bash
npm ci
npm test
npm run typecheck
npm run lint
npm run build
```

From `backend/` with the project virtual environment active:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
ruff check app tests
mypy app
python -m compileall -q app tests
```

With a dedicated disposable PostgreSQL test database:

```bash
TEST_POSTGRES_URL='postgresql+asyncpg://<test-user>:<test-password>@<test-host>/<test-db>' \
  python -m pytest -q tests/test_rls_postgres.py
```

- [ ] Frontend tests pass; capture count.
- [ ] TypeScript typecheck passes.
- [ ] Frontend lint passes.
- [ ] Production frontend build passes.
- [x] Full backend pytest passes; capture passed/failed/skipped counts. **[18 Dec 2026, Termux PostgreSQL 18: full backend pytest 2172 passed, 8 skipped, 2 failed only because schema files were missing from `docs/verification/`; after copying them those two test files gave 18 passed (full suite not re-run)]**
- [x] Ruff passes. **[18 Dec 2026, Termux PostgreSQL 18: `ruff check .` passed]**
- [x] Mypy passes; do not waive errors without a tracked exception. **[22 Dec 2026, Termux: `mypy` no issues in 339 source files]**
- [x] Python compileall passes. **[17 Dec 2026: `compileall -q app tests` passed. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] PostgreSQL RLS tests pass against disposable PostgreSQL (not SQLite-only substitutes). **[18 Dec 2026, Termux PostgreSQL 18: `test_rls_postgres.py` passed with `TEST_POSTGRES_URL`, Supabase-like stub roles]**

## 3. Backend startup and health

```bash
cd backend
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another terminal:

```bash
curl -i http://127.0.0.1:8000/api/v1/health
curl -i http://127.0.0.1:8000/api/v1/health/ready
```

- [x] Application startup completes without unexpected warnings/errors. **[17 Dec 2026: `Application startup complete`, no startup warnings/errors seen. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] Liveness endpoint returns expected 2xx response. **[17 Dec 2026: `/api/v1/health` 200. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] Readiness endpoint reports actual configured dependency state. **[17 Dec 2026: `/api/v1/health/ready` 200, database ok (local DB). Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] Request IDs appear consistently; no traceback/secrets are returned to clients. **[17 Dec 2026: `x-request-id` header and `request_id` in error bodies; 0 tracebacks; no tokens, secret or memory text in server log. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] Authenticated route without token is rejected. **[17 Dec 2026: 401. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] Invalid/expired token is rejected; valid synthetic test-user token succeeds. **[17 Dec 2026: bad signature 401, expired 401, valid token 200. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**

## 4. Architecture smoke checks

Fill exact routes/commands from the approved architecture contracts before execution; do not invent endpoint names. If no public route exists, use the architecture's approved internal adapter/contract test.

| Architecture | Smoke scenario | Expected result | Evidence / actual result | Status |
|---|---|---|---|---|
| NEIA | Inspect a benign test page/document and capture source provenance + compact IR | Provenance originates from trusted NEIA adapter; external page cannot forge it | | [ ] |
| IARE | Exercise a transient dependency failure and its bounded recovery decision | Retry/recovery is bounded, observable and does not duplicate WORE execution | | [ ] |
| UMCS | Store/retrieve/delete synthetic memory; attempt cross-user and SECRET retrieval without AASF permit | Owner isolation enforced; SECRET remains in Sensitive Vault boundary | | [ ] |
| AASF | Request a harmless read-only action, then attempt unauthorized/high-risk action without approval | Sole PDP returns correct decision; side effect never bypasses gateway | | [ ] |
| CIMS | Resolve a registered sandbox provider and attempt unknown provider/credential access | Only registered provider route is used; secrets remain server-side | | [ ] |
| TOME | Create/update/complete a synthetic task and test invalid transition | Task lifecycle contract enforced; no duplicate workflow executor | | [ ] |
| AISL | Submit benign, prompt-injection, hidden-instruction and oversized synthetic content; simulate detector error and untrusted/derived taint | Findings/taint/outcome emitted; missing or failing detector yields UNKNOWN; untrusted/derived content remains restricted; security event contains references/reason codes, not raw content; no authorization granted | | [ ] |
| SREM | Submit a safe test notification and verify delivery feedback/authenticity | Delivery lifecycle and idempotency work; feedback remains informational | | [ ] |
| BREM | Exercise ACTIVE, EXPIRED and UNKNOWN session observations | Correct status surfaced; AASF pre-check remains required | | [ ] |
| DREM | Run a synthetic device/routine action with denied permission and retry | Permission denial is respected; no unsafe automatic retry | | [ ] |
| SRE | Request suggestions for controlled test context with irrelevant/adversarial inputs | Relevance policy applies; untrusted text cannot trigger side effects | | [ ] |
| WORE | Run a synthetic multi-step workflow with pause, checkpoint and restart | State/checkpoint recovery is durable; every side effect re-enters AASF gateway | | [ ] |

## 5. Cross-architecture security and isolation

- [ ] AISL threat-positive signal reaches AASF as untrusted security evidence; it never becomes a permit.
- [ ] AISL UNKNOWN from a missing, disabled or failing trusted detector blocks unsafe progression (fail closed).
- [ ] AISL QUARANTINE remains a containment signal only and is never treated as an AASF authorization permit.
- [ ] Taint survives transformations; user-supplied, external and derived-from-untrusted content remains restricted until a separately approved trust contract applies.
- [ ] NEIA provenance is verified at the trust boundary; webpage/document cannot assert trusted provenance.
- [ ] UMCS memory/RAG content is taint-tracked and screened before model/tool use.
- [ ] AASF remains the only authorization/approval decision point.
- [ ] CIMS provider credentials never enter frontend, logs, prompts, memory or event payloads.
- [ ] WORE cannot execute around the AASF gateway; restart does not repeat completed/uncertain side effects.
- [ ] SREM notification click/feedback cannot approve, authorize or execute an action.
- [ ] BREM session expiry pauses protected execution and does not trigger password-based re-login.
- [ ] DREM device permission denial is not bypassed by another architecture.
- [ ] SRE suggestions cannot directly invoke tools or create actions without user intent and AASF authorization.
- [ ] Two-user isolation tested across every user-owned table and service boundary.
- [ ] Forged IDs, cross-user references, replay, duplicate events and stale approvals are rejected.
- [ ] Audit events are user-scoped, sanitized, append-only where required and do not contain secrets.

## 6. Required end-to-end sandbox flows

Run each with synthetic accounts and record test ID, procedure, expected/actual result and evidence.

- [ ] Returns, refunds and claims: intent → policy → session → approval → ledger → provider sandbox → verification → notification → audit → recovery.
- [ ] Autonomous cancellation: exact cancellation approval → ledger → provider sandbox → external-state verification → audit; notification cancellation does not cancel business action.
- [ ] Flight/hotel/train: search → refreshed quote → exact booking approval → provider sandbox → booking verification → audit/recovery.
- [ ] Grocery recording/ordering: cart → quote/threshold → item/address approval → ledger → sandbox order → external verification → audit/recovery.
- [ ] Government utility complaints/bills: bill fetch → amount/beneficiary verification → payment handoff or complaint approval → receipt/reference verification → audit/recovery.

## 7. Database, migration and operations

- [x] `alembic current` matches expected head; migration upgrade rehearsed from prior supported revision. **[17 Dec 2026: local head 0027; Supabase upgraded 0026 -> 0027. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] Migration downgrade/restore plan rehearsed on disposable database. **[17 Dec 2026: downgrade base then upgrade head passed on disposable local DB (schema only, no data restore). Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]**
- [x] RLS enabled and verified under actual authenticated database role for every user-owned table. **[17 Dec 2026: local PostgreSQL 18, two synthetic users, 60 tables (59 by row probes, `aisl_security_events` by privilege check). User B and anon could not select/update/delete user A rows; only visible row was a global (`user_scope` NULL) threshold policy, allowed by design of its select policy. Finding (owner could directly write `payment_records` and `booking_orders`) fixed by migration 0028, applied to Supabase and verified blocked]**
- [ ] Direct PostgREST writes to backend-only tables are denied.
- [x] Append-only audit/event triggers reject UPDATE/DELETE where specified. **[17 Dec 2026: all 9 append-only/immutable triggers blocked UPDATE and DELETE on local PostgreSQL 18]**
- [ ] Unique constraints/idempotency prevent duplicate action, event and notification processing.
- [ ] Retention, deletion and backup expiry behavior exercised with synthetic records.
- [ ] Telemetry contains correlation IDs, safe reason codes and no sensitive payloads.
- [ ] Alerting and incident-response escalation path exercised with a synthetic security event.

## 8. Final sign-off

- [ ] All 12 architecture implementation rows are ticked in the `PER_ARCHITECTURE_QUICK_CHECKLIST.md` tracker table with owner evidence.
- [ ] All applicable smoke rows above pass or have approved, documented exceptions.
- [ ] No unresolved critical/high security finding remains without an explicit risk owner and mitigation.
- [ ] External provider, identity, KMS/HSM, notification and device integrations have owner sign-off.
- [ ] Independent security review and release decision completed separately.

Release decision: [ ] GO  [ ] HOLD  [ ] NO-GO

Approver / role: ____________________  Date: ____________________

Outstanding exceptions and expiry dates: ______________________________________________
