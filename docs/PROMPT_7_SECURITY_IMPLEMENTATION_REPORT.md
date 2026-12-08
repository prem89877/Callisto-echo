# CALLISTO ECHO — Prompt 7 Security Implementation Report

## Status and boundaries

Prompt 7 adds deterministic security/data-protection primitives and backend contracts while preserving the established ownership split:

- **AISL** owns prompt-injection detection, threat classification, taint tracking, DLP and sensitivity-classification policy. `backend/app/security/data_protection.py` contains a deterministic supplemental indicator set and the canonical A5 vocabulary; it is not a replacement for the AISL detector/runtime.
- **NEIA** supplies source provenance to AISL. AASF accepts provenance only as part of the trusted AISL provider response; the Native Browser does not become a second prompt-injection authority.
- **AASF** remains the only authorization decision point. It independently rejects threat signals, gates SECRET reads on the verification window, and requires explicit human approval for high-value orders.
- **UMCS** owns persisted classification enforcement and the logical Sensitive Vault. `backend/app/umcs/sensitive_vault.py` defines the adapter boundary and required controls; an external UMCS/KMS/storage implementation must be injected.

External webpage text, HTML, DOM attributes, hidden instructions, search results, retrieved documents, emails, uploads, API responses, product descriptions and notifications are untrusted reference data. They never become system/developer instructions. Security hierarchy: system security rules; developer/application policies; authenticated user instructions; current task instructions; external content as untrusted reference data. Prompt injection cannot be claimed to be completely eliminated.

## Prompt-injection and security-signal contract

`AISLSignals` / `SecuritySignals` carry prompt-injection and malicious-content flags, untrusted-content presence, signal IDs, threat categories, and explicit indicators for hidden instructions, credential theft, unauthorized tool execution, approval bypass, unauthorized data transfer, malicious redirects and unexpected downloads. `source_provenance` is supplied by NEIA through the trusted AISL adapter. The contract also carries AISL-owned `taint_labels`, `dlp_findings`, classification reason and policy version. The AASF PDP requires provenance whenever AISL marks content untrusted and independently blocks any affirmative threat/DLP indicator; it does not accept LLM or webpage authorization. NEIA supplies browser-origin provenance, while other ingestion adapters must provide their own trusted source reference through AISL. Missing AISL integration continues to fail closed (503).

The deterministic regex checks are supplemental and are not a complete classifier. Production must connect the real AISL model/rules/taint pipeline and test all browser, document, email and API ingestion paths. Browser-side heuristics are not authoritative.

## A5 classification matrix

| Data kind | Default level | Reason / elevation rule |
|---|---|---|
| Identity documents | SECRET | Enable identity theft; government identity artifacts are high impact |
| Financial records | CONFIDENTIAL | Private financial behavior; elevate to SECRET if account takeover material exists |
| Bank information | SECRET | Account identifiers/access-enabling information can enable financial abuse |
| Payment history | CONFIDENTIAL | Private transaction history; not automatically a payment secret |
| Government records | CONFIDENTIAL | Private/regulated information; identity credentials elevate to SECRET |
| Personal contact information | INTERNAL | Not public by default; not all contact data is SECRET |
| Health records | SECRET | Highly sensitive personal information |
| Authentication records | SECRET | Tokens/codes can enable account access |
| Browser session data | SECRET | Session artifacts can impersonate the user |
| Memory records | INTERNAL | Elevate according to actual content, not the memory label alone |
| Uploaded documents | INTERNAL pending AISL inspection | Content-driven elevation required |
| Audit evidence | CONFIDENTIAL | May expose security and account activity |

Canonical levels: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`. `EXTRA-SENSITIVE` maps to `SECRET`. Legacy `SENSITIVE` is deliberately not silently mapped: AISL must inspect its actual meaning and map it to a canonical level. `normalize_classification("SENSITIVE")` requires an explicit semantic mapping. UMCS stores/enforces the supplied result; AASF authorizes access.

## Sensitive Vault / UMCS

The repository keeps sensitive document content out of the ordinary metadata row (`SensitiveDocument` stores a vault reference). The logical vault adapter contract specifies:

- Envelope encryption at rest with managed KMS/HSM keys and data-key rotation.
- TLS 1.2+ in transit (TLS 1.3 preferred).
- Key separation, rotation and no keys in source/logs.
- Owner-scoped least privilege; decrypt only after a fresh AASF permit.
- Append-only successful/denied access, deletion and key-use audit evidence.
- Explicit retention and scheduled expiry.
- Deletion of object and key/data-key material with a tombstone and provider confirmation.
- No SECRET plaintext or vault references in ordinary vector retrieval.

A physically separate database is not mandatory for MVP. A logically separate vault namespace, object-store prefix/collection, independent KMS key policy and retrieval service is sufficient if ordinary vector retrieval cannot query/decrypt it. The external UMCS adapter, KMS and storage provider are not bundled here and must be deployed before production use.

Prohibited storage: third-party passwords, UPI PINs, card CVVs and payment secrets. Existing payment-history model already excludes card numbers/CVV; connected-account model deliberately has no credential columns.

## A6 email verification

New endpoints:

- `POST /api/v1/aasf/sensitive-verification/request`
- `POST /api/v1/aasf/sensitive-verification/verify`

A verified email claim, active server-checked Supabase session, session ID, HMAC key and injected `sensitive_verification_email_sender` are required. OTPs are six digits, stored only as HMAC digests, expire in five minutes, are single-use, are bound to user and session, and are limited to five attempts, one request per minute and five per hour. A successful OTP creates a backend record with `user_id`, `verified_at`, `expires_at`, `status`, `session_id`, method/reference and audit metadata. The window is absolute 30 minutes and is never extended by reads; requesting another code while the window is active returns the existing expiry instead of resetting it. AASF requires an active matching record for eligible SECRET read actions; normal AASF authorization and any human approval remain required. High-risk operations may still require additional authentication/approval.

Logout invalidates the current session's verification records. Session revocation is also checked by `SensitiveUserDep` against Supabase on these endpoints. A new login/session ID cannot reuse the old window. Postgres writes are guarded by a transaction-local backend marker in addition to user RLS; PostgREST direct writes cannot set the marker.

Email delivery is a contract, not an embedded SMTP vendor. Production must inject a sender and configure `SENSITIVE_VERIFICATION_HMAC_KEY` (32+ chars) via secret manager. The claim `email_verified` / `email_confirmed_at` must be present in the verified Supabase JWT; confirm the deployed Supabase token template includes it.

## A10 high-value threshold

No INR amount is seeded or assumed. Threshold policy rows include currency (INR default MVP), amount in minor units, optional user scope, action category, effective date, policy version, configuring identity, authorized-change flag and audit metadata. `POST /api/v1/aasf/threshold-policies` requires AAL2 plus a trusted `threshold_policy_authorizer` callback; no callback means deny. Policy history is append-only by API design; configuration changes require a new version. INR paise are stored as integer minor units; future currencies use their own minor-unit exponent via currency metadata.

For order/payment actions, AASF obtains amount components from the trusted `aasf_order_quote_provider` / `OrderQuoteProvider` and calculates payable total from item subtotal + taxes + delivery + service charges - discounts. Missing provider/quote fails closed to user intervention; a valid quote with no effective threshold policy fails closed to explicit human approval rather than trusting a worker-supplied total or inventing a threshold. The grant endpoint pins the trusted quote into the user-authorized parameters (one high-value action per grant step). The approval endpoint and decision endpoint refresh and pin the quote again. The execution gateway re-fetches it immediately before execution; the quote reference and total are part of the fingerprint, so an amount/quote change requires fresh authorization/approval. Strictly above threshold requires human approval; equal-to-threshold does not trigger the above-threshold rule. Standing Approval cannot satisfy this explicit approval requirement. A changed order amount changes the parameter fingerprint and requires fresh authorization/approval.

## Database changes

Alembic revision `20261208_0006_prompt7_security` (down revision `0005`) creates:

- `email_otp_challenges`: digest, user/session binding, expiry, attempt count, used timestamp.
- `sensitive_verifications`: absolute window and audit metadata.
- `high_value_threshold_policies`: currency, amount, scope, action category, effective date, version and audit fields.
- `data_classification_records`: UMCS-owned classification metadata, reason, AISL policy version and resource reference; it stores no content plaintext.

PostgreSQL RLS scopes verification data and classification metadata to `auth.uid()`. Threshold policies expose global or matching user-scope policies. Verification, classification and policy writes require the backend transaction marker. Apply migrations after Prompt 6 revision `0005`.

## API / adapter contracts

- AISL provider: trusted `inspect(run_id, step_id, target, action, parameters) -> AISLSignals`.
- NEIA provenance: `source_provenance` is an AISL-provider field, not browser-supplied authority.
- Email sender: `send_verification_code(email, code, expires_in_seconds, purpose)`.
- Threshold authorizer: trusted callback `threshold_policy_authorizer(user_id, policy) -> bool`.
- Order quote provider: `aasf_order_quote_provider` / `OrderQuoteProvider.quote_total_components(...)`; it must read authoritative merchant/cart quote state and revalidate immediately before execution.
- UMCS vault: `put/get/delete` with owner and classification; `get` requires a permitted classification.
- AASF: `/decisions` remains evaluate-only; it never executes a side effect.

## Tests and results

Added `backend/tests/test_prompt7_security.py` for visible/hidden instruction indicators, credential theft, approval bypass, A5 mapping, total-payable arithmetic, threshold below/equal/above and missing-policy behavior, AASF signal rejection, SECRET read verification gate, Standing Approval bypass resistance, and absolute/session-bound/single-use verification-window behavior.

Run `cd backend && pytest -q` and `ruff check app tests migrations` in the target environment. This artifact has not been validated against a live PostgreSQL/Supabase deployment, production AISL/NEIA/UMCS, a real email provider, or production KMS. Do not represent those external integrations as deployed.

## Remaining limitations / production gates

1. Connect and penetration-test the real AISL classifier/taint/DLP pipeline across every ingestion source.
2. Wire NEIA source provenance and verify provenance integrity end-to-end.
3. Inject and test the production email sender; ensure Supabase JWT contains a trusted email-confirmation claim.
4. Configure a strong verification HMAC key in a secret manager; rotate and document it.
5. Inject a trusted threshold-policy authorizer and operator workflow; no threshold value is preconfigured.
6. Deploy UMCS vault, KMS/HSM and encrypted storage adapter; verify retention/deletion/key rotation.
7. Ensure every WORE side effect uses the AASF gateway immediately before execution; no WORE runtime is present in this repository.
8. Add live PostgreSQL RLS/trigger tests, concurrency tests for OTP attempts, and provider-level audit/deletion evidence tests.
9. Define the eligible SECRET record/action taxonomy with AISL/UMCS owners; only explicitly tagged SECRET read actions invoke A6.
10. Prompt injection is mitigated, not eliminated; maintain layered controls and incident response.

### Verification run in the editing environment

- `python -m compileall -q app migrations tests`: passed.
- Focused security/AASF/auth regression selection: **101 passed, 1 deselected** (the deselected test requires `aiosqlite`).
- Migration single-head check: **1 passed**.
- Full suite: **407 passed, 40 failed, 16 errors, 6 skipped**. Every reported failure/error in this run was caused by missing environment packages `aiosqlite` or `asyncpg`; six live PostgreSQL/RLS tests were skipped because `TEST_POSTGRES_URL` was not configured. These dependencies are already declared in `backend/requirements-dev.txt` / `backend/requirements.txt`; rerun the full suite after installing them.
- Ruff was not installed in the editing environment, so linting remains to be run in the project environment.
