# CALLISTO ECHO — Prompt 7 Manual Deployment & Verification Checklist

Use this checklist with `docs/PROMPT_7_SECURITY_IMPLEMENTATION_REPORT.md`. Do not enable production side effects until every applicable production gate is complete.

## A. Source and migration

- [ ] Overlay the updated files onto the exact CALLISTO ECHO project revision used for this delivery.
- [ ] Review `backend/migrations/versions/20261208_0006_prompt7_security.py`; confirm the deployed database is at revision `0005` before upgrade.
- [ ] Back up the database and rehearse upgrade/downgrade in staging.
- [x] Apply `alembic upgrade head` from `backend/`. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]**
- [x] Verify all four new tables, indexes, constraints, RLS policies and write-guard triggers exist in PostgreSQL. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]**
- [ ] Verify `data_classification_records` stores canonical AISL classifications, reasons and policy versions without plaintext content.
- [ ] Confirm authenticated users cannot directly insert/update OTP challenges, verification windows, classification records or threshold policy rows through PostgREST.
- [ ] Confirm the API transaction sets the internal marker only in trusted backend code paths.

## B. AISL / NEIA / AASF integration

- [ ] Deploy the trusted AISL provider; missing/unavailable AISL must continue to fail closed.
- [ ] Connect AISL prompt injection detection, threat classification, taint tracking and DLP/sensitivity classification.
- [ ] Connect NEIA provenance to the AISL response; never accept webpage/browser-provided provenance as trusted.
- [ ] Verify all signal fields are mapped: instruction override, prompt extraction, credential theft, unauthorized tool execution, approval bypass, unauthorized data transfer, hidden HTML, malicious redirect and unexpected download.
- [ ] Verify untrusted content without trusted source provenance is blocked for user intervention; browser provenance must come from NEIA.
- [ ] Verify AASF rejects each affirmative threat/DLP signal independently of LLM/browser output.
- [ ] Confirm Native Browser is not made a second prompt-injection authority.
- [ ] Confirm webpages, HTML/DOM, search results, documents, emails, API responses, product descriptions and notifications remain untrusted data.
- [ ] Confirm external content cannot trigger payments, bookings, cancellations, refunds, complaints, credential access or exports without fresh AASF authorization and required human approval.
- [ ] Verify all WORE side effects call the AASF gateway immediately before execution; disable every bypass path.

## C. A5 classification and inventory

- [ ] Adopt only `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET` as canonical persisted levels.
- [ ] Map `EXTRA-SENSITIVE` / `EXTRA_SENSITIVE` to `SECRET`.
- [ ] Inventory legacy `SENSITIVE` rows and have AISL classify by actual meaning; do not bulk-map without review.
- [ ] Review identity documents, financial records, bank information, payment history, government records, contact details, health records, authentication records, browser sessions, memory, uploads and audit evidence.
- [ ] Record classification reason and any elevation rule for each data kind.
- [ ] Confirm UMCS stores/enforces the AISL-supplied classification; AASF alone authorizes access.
- [ ] Verify unknown/unclassified sensitive-record reads fail closed until AISL supplies a canonical classification.

## D. UMCS Sensitive Vault

- [ ] Deploy the UMCS adapter implementing `put/get/delete`; keep vault data out of ordinary vector retrieval.
- [ ] Configure KMS/HSM-backed envelope encryption at rest and TLS 1.2+ in transit.
- [ ] Configure key rotation, least privilege, service identity separation and no key material in logs/source.
- [ ] Ensure vault `get` validates an AASF permit reference before decrypting/retrieving content.
- [ ] Enable append-only successful/denied access, deletion and key-use audit evidence.
- [ ] Configure retention and verified deletion of object plus key/data-key material.
- [ ] Verify no third-party passwords, UPI PINs, card CVVs or payment secrets are stored.
- [ ] Confirm logical vault separation prevents ordinary vector search from retrieving SECRET content; a separate physical DB is optional for MVP.

## E. A6 email verification

- [ ] Configure `SENSITIVE_VERIFICATION_HMAC_KEY` with at least 32 random characters using the production secret manager.
- [ ] Inject a production `sensitive_verification_email_sender`; do not use a development/mock sender in production.
- [ ] Confirm the verified Supabase JWT includes a trustworthy `email_verified` or `email_confirmed_at` claim.
- [ ] Confirm email address is token-derived and session ID is present; never accept either from request body.
- [ ] Confirm OTP is six digits, stored only as an HMAC digest, and expires after five minutes.
- [ ] Test single-use behavior, wrong-code attempt counter, five-attempt lockout, one-request-per-minute and five-per-hour limits.
- [ ] Test challenge binding to both user and session; another user/session must not validate it.
- [ ] Test successful verification starts `expires_at = verified_at + 30 minutes` exactly.
- [ ] Access multiple eligible SECRET records; confirm each access uses the same expiry and never extends it.
- [ ] Request another verification code while the 30-minute window is active; confirm the existing expiry is returned and the timer is not reset.
- [ ] Test access at 29:59 succeeds when otherwise authorized and at 30:00 fails.
- [ ] Test expired, reused, malformed and unauthorized OTPs.
- [ ] Test logout invalidates the current session verification record; global logout invalidates all user windows.
- [ ] Test Supabase session revocation prevents further sensitive verification/access.
- [ ] Confirm email verification never replaces AASF authorization or human approval.
- [ ] Test high-risk actions still require additional authentication/approval when applicable.

## F. A10 high-value threshold

- [ ] Do not configure or assume an INR amount until the authorized production owner approves it.
- [ ] Inject the trusted `threshold_policy_authorizer`; without it, policy changes must be denied.
- [ ] Inject `aasf_order_quote_provider` for authoritative merchant/cart amount components; missing quote must require user intervention.
- [ ] Verify the grant endpoint pins one trusted quote per high-value action/grant step.
- [ ] Verify the approval and decision endpoints refresh the quote.
- [ ] Verify the AASF execution gateway re-fetches the quote immediately before execution and pins quote reference/total into the approval fingerprint.
- [ ] Create a policy with currency, integer minor-unit threshold, optional user scope, action category, effective date, version and authorized operator identity.
- [ ] Confirm INR is the MVP currency and currency metadata supports future minor-unit exponents.
- [ ] Confirm policy changes create new versioned rows and audit events; no silent overwrite.
- [ ] Test total payable calculation: subtotal + taxes + delivery + service charges - discounts.
- [ ] Test below threshold, exactly equal to threshold and above threshold.
- [ ] Test valid quote but no configured threshold policy; require explicit human approval.
- [ ] Test missing/invalid amount components or quote; both must fail closed.
- [ ] Test changed order amount/quote reference causes fresh authorization and approval.
- [ ] Test Standing Approval cannot bypass above-threshold explicit human approval.
- [ ] Test unauthorized threshold policy modification is rejected and audited.

## G. Regression and release

- [ ] Install `backend/requirements-dev.txt` and runtime dependencies.
- [x] Run `cd backend && pytest -q`. **[18 Dec 2026, Termux PostgreSQL 18: full backend pytest 2172 passed, 8 skipped, 2 failed only because schema files were missing from `docs/verification/`; after copying them those two test files gave 18 passed (full suite not re-run)]**
- [x] Run `cd backend && ruff check app tests migrations`. **[17 Dec 2026, Termux MCP: `ruff check .` in backend passed (ruff 0.15.19)]**
- [x] Run live PostgreSQL migration, RLS and trigger tests; SQLite is not a substitute for PostgreSQL RLS. **[18 Dec 2026, Termux PostgreSQL 18: migration up/down, RLS tests and trigger blocking passed]**
- [ ] Run concurrency tests for simultaneous OTP attempts and challenge replay.
- [ ] Run visible and hidden prompt-injection tests for HTML, uploaded documents, product descriptions, emails and retrieved documents.
- [ ] Run unauthorized export/data-transfer and credential-theft scenarios.
- [ ] Review audit logs and confirm no OTP plaintext, credentials, tokens or secret material are logged.
- [ ] Verify rollback procedure in staging.
- [ ] Keep payments, bookings and other external side effects disabled until AISL, WORE, UMCS, email, threshold operator and PostgreSQL gates are signed off.

## H. Sign-off record

- AISL owner: ____________________  Date: __________
- NEIA owner: ____________________  Date: __________
- AASF/security owner: ____________  Date: __________
- UMCS/vault owner: ______________  Date: __________
- Database/release owner: _________  Date: __________
- Threshold policy authority: _____  Date: __________
- Production readiness decision: PASS / HOLD

## I. Editing-environment test note

- `compileall`: passed.
- Focused security/AASF/auth tests: 101 passed, 1 deselected (the deselected test requires `aiosqlite`).
- Full test suite: 407 passed, 40 failed, 16 errors, 6 skipped. All failures/errors were due to `aiosqlite` or `asyncpg` not being installed in the editing environment; six PostgreSQL/RLS tests were skipped because `TEST_POSTGRES_URL` was unset.
- Ruff was not installed during the editing run. Install `backend/requirements-dev.txt`, rerun `pytest -q`, and run Ruff in the project environment.
