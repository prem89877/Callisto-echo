# CALLISTO ECHO — Prompt 8 Implementation Report

## Scope and ownership

This increment adds AASF-side contracts and persistence only. It does **not** add a Notification Service, delivery worker, channel selection, retries for provider delivery, notification preferences, quiet-hour scheduler, or provider adapter. SREM remains the delivery owner; CIMS remains provider-adapter owner; AASF remains the policy decision point and sole source for the five approval/security notification requests.

The repository does not contain the SREM service, CIMS adapters, WORE runtime, BREM runtime, Shared Job Runner, or complete Section 16.2A workflow integration. Those are external integration boundaries, not claimed as implemented. The existing `session_enforcement.py` ownership and BREM pre-check helpers are preserved.

## Notification request contract (schema v1.0)

Owner: AASF. Caller: AASF authorization/approval/session-security flows. Receiver: SREM. Required fields: `source_architecture=AASF`, opaque `user_reference`, registered `notification_type`, `priority_class`, `safe_title`, `safe_message`, opaque `action_reference`, timezone-aware `expires_at`, stable `idempotency_key`, opaque `business_reference`. No credentials, OTPs, CVVs, tokens, cookies, full sensitive identifiers, or execution parameters are allowed. Sensitive details are fetched only after authenticated navigation and fresh AASF authorization.

A click is navigation only. It cannot approve or execute. Push quick actions cannot grant approval. Expired, rejected, superseded and resolved approvals are non-actionable. Cancelling a notification does not cancel its business action.

## D44 and D49

D44 channel decision helper respects explicit push disable and denied OS permission, records the `p0_push_suppressed` condition, keeps in-app eligibility independent, does not automatically escalate, and never unblocks the protected action. Quiet-hours bypass is represented only as an explicit audited policy input and cannot override disabled push or denied OS permission. Actual preference storage and SREM channel execution remain external.

D49 registry contains exactly five enabled P0-capable AASF types: `APPROVAL_REQUIRED`, `STANDING_APPROVAL_REQUIRED`, `REAUTH_REQUIRED`, `SECURITY_CRITICAL`, `ACCOUNT_SECURITY_CHANGE`. Each has maximum priority P0. The migration seeds these five registry rows; producers must not promote arbitrary types. Runtime registry enforcement must be wired by AASF integration before production; the pure contract validator rejects arbitrary P0 types.

## Outbox and delivery feedback

`aasf_notification_intents` is the AASF-owned intent persistence model, with stable event ID, schema version, idempotency key, retry count, acknowledgement, quarantine-capable status, business reference, cancellation and supersession fields. The database uniqueness constraints enforce event and idempotency identity per user. Business-state and intent atomicity must be achieved by staging both in the same transaction where they share a database. A timeout is UNCERTAIN; re-dispatch must preserve the same logical key and use a fresh authenticated envelope. Dispatch must use existing Shared Job Runner mechanics; none is added here.

SREM `NOTIFICATION_DELIVERY_STATE` feedback accepts only `ACCEPTED`, `PROVIDER_ACCEPTED`, `FAILED_FINAL`, `SUPPRESSED`, `EXPIRED`, `CANCELLED`. It is stored as informational audit evidence only and is not an AASF decision input. P0 `FAILED_FINAL` must be surfaced to audit monitoring. SREM feedback ingestion/authenticity and runtime routing remain integration work.

## Audit, administration and privacy

The existing audit sanitizer remains in place. A structured append-only audit event model adds per-user sequence uniqueness and architecture/run/step/action/target/approval/policy/outcome metadata. Sensitive values must be redacted before persistence. User-specific RLS and append-only triggers are added for audit feedback and structured security events. Admin access events have no general authenticated read grant; privileged operations require separate role policy, MFA, least privilege, separation of duties, reason capture and audited emergency access. This repository has no admin identity/role provider, so role assignment and periodic access-review execution are integration gates, not claimed as live enforcement.

Consent evidence is versioned and supports grant/withdrawal as separate records. Account recovery, session revocation, export, deletion and retention propagation require integration with the identity provider, UMCS and storage owners. Backup requirements are documented as deployment controls: envelope encryption, separately held KMS/HSM keys, restricted restore roles, integrity verification, restore drills, retention and deletion/expiry. No key management service is implemented here.

Indian DPDP Act applicability, notices, lawful basis, retention schedule, processor contracts, grievance workflow and cross-border handling require counsel/DPO review. No legal compliance claim is made.

## Versioned API / event contracts

No unresolved HTTP endpoints or status vocabulary are invented. The following are versioned interface contracts pending owner confirmation where noted:

| Contract | Owner | Caller | Inputs | Outputs | Failure states | Security boundaries | Versioning |
|---|---|---|---|---|---|---|---|
| Authorization request v1 | AASF | WORE | `AuthorizationRequest` | PDP decision | Missing trust signals/session/approval → deny | Fail closed; WORE cannot self-approve | v1 (existing); additive-only within major; breaking change = new major |
| Authorization decision v1 | AASF | WORE | Authorization request | Decision per `aasf/contracts.py` vocabulary | Unknown decision → treated as deny | WORE cannot bypass gateway | v1 (existing); additive-only within major; breaking change = new major |
| Risk classification v1 | AASF | AISL (signals), AASF PDP | Risk assessment + trusted AISL signals | Risk class | Missing/untrusted AISL → fail closed | Provenance-checked signals only | v1 (existing); additive-only within major; breaking change = new major |
| Human approval v1 | AASF | Authenticated user flow | Approval request + signed evidence | Approval record | Expired / rejected / superseded / replayed → non-actionable | Notification click is never approval | v1 (existing); additive-only within major; breaking change = new major |
| Standing approval v1 | AASF | Authenticated user flow | Scope, expiry, usage, revocation | Standing approval record | Expired / revoked / out-of-scope → fresh approval needed | Cannot bypass explicit high-value approval | v1 (existing); additive-only within major; breaking change = new major |
| Approval verification v1 | AASF | WORE | Signed approval + parameter fingerprint | Verified / rejected | Reused, expired or fingerprint mismatch → reject | Single-use binding | v1 (existing); additive-only within major; breaking change = new major |
| Action Intent Ledger v1 | AASF | WORE | Intent + external-state evidence | Ledger state transition | Unknown outcome → external verification, no blind retry | No success without verified evidence | v1 (existing); additive-only within major; breaking change = new major |
| Session Health v1 | AASF | BREM, WORE | Session assessment / BREM pre-check | Session status | AASF unavailable/timeout → controlled fallback (thresholds [VALIDATE WITH AASF]) | AASF owns auth-required notice; WORE owns pause | v1 (existing); additive-only within major; breaking change = new major |
| AISL security signals v1 | AISL | AASF | Signals with provenance | Accepted / rejected signal | Untrusted provenance or missing provider → fail closed | Integration-protocol authenticated | v1 (existing); additive-only within major; breaking change = new major |
| Notification request v1.0 | AASF | AASF outbox dispatch (Shared Job Runner); receiver SREM | `source_architecture`, `user_reference`, `notification_type`, `priority_class`, `safe_title`, `safe_message`, `action_reference`, `expires_at`, `idempotency_key`, `business_reference` | SREM acceptance (external schema, [VALIDATE WITH AASF]) | Timeout → UNCERTAIN, same key + fresh envelope; unregistered type → rejected | No sensitive payload; P0 only for 5 registered types | 1.0; `schema_version` stored per record; additive-only within major; breaking change = new major + [VALIDATE WITH AASF] |
| Notification cancel/supersede v1.0 | AASF | AASF outbox | Opaque event/business reference + reason | Cancellation/supersession record; SREM ack semantics [VALIDATE WITH AASF] | Unknown reference → no-op, audited | Notification-only; never cancels the business action | 1.0; `schema_version` stored per record; additive-only within major; breaking change = new major + [VALIDATE WITH AASF] |
| NOTIFICATION_DELIVERY_STATE v1.0 | SREM | SREM → AASF (via injected verifier) | State ∈ ACCEPTED, PROVIDER_ACCEPTED, FAILED_FINAL, SUPPRESSED, EXPIRED, CANCELLED | Informational audit record | Unverified/forged/unknown state → rejected | Cannot authorize, approve, reject or complete; P0 FAILED_FINAL audit-visible | 1.0; `schema_version` stored per record; additive-only within major; breaking change = new major + [VALIDATE WITH AASF] |
| Audit event v1.0 | AASF | Trusted backend event producers | Structured user event envelope | Append-only audit row | DB failure → not claimed committed; protected action fails closed | Append-only, RLS, redaction, per-user sequence uniqueness | 1.0; `schema_version` stored per record; additive-only within major; breaking change = new major + [VALIDATE WITH AASF] |
| Execution rejection v1 | AASF | WORE | Decision + reason | Rejection record | —, fail closed | No success without verified evidence | v1 (existing); additive-only within major; breaking change = new major |
| Recovery/revalidation v1 | AASF | WORE | Recovery checks + fresh authorization | Revalidation result | External state / approval / session invalid → re-authorize | Fresh AASF evaluation required | v1 (existing); additive-only within major; breaking change = new major |

`[VALIDATE WITH AASF]`: canonical source-architecture enum for non-AASF event types; SREM envelope/authentication and acknowledgement schema; cancellation/supersession acknowledgement semantics; exact Section 16.2A fallback timeout and recovery thresholds; Shared Job Runner dispatch envelope; D44 audited quiet-hours bypass policy identifier; admin role taxonomy and emergency-access approver; DPDP retention and deletion schedule.

## Database and RLS

Migration `20261208_0007_prompt8_notification_privacy.py` follows `0006`. It creates notification intent, delivery feedback, consent, administrative access evidence, type registry and structured security audit tables. User-owned tables use forced RLS and `auth.uid()` ownership. Feedback/audit rows are append-only. Notification intent, consent, feedback and structured audit inserts require the transaction-local `app.aasf_internal_write` marker set by the trusted server-side `attach_aasf_write_context()` helper after user context is attached; direct authenticated clients have no equivalent public API path. The helper must only be called by trusted AASF/SREM backend service code. Admin event table has no broad authenticated access grant and requires a separately provisioned privileged backend role. Non-PostgreSQL migration tests validate DDL shape only; live PostgreSQL RLS/trigger tests are required.

## Error handling matrix

| Failure | Required behavior |
|---|---|
| DB failure | Do not claim intent/audit committed; fail closed for protected action |
| SREM timeout | Mark UNCERTAIN; same idempotency key, fresh authenticated envelope |
| SREM final failure | Audit-visible, especially P0; action remains gated |
| Approval expiry/rejection/supersession | Non-actionable; fresh AASF workflow required |
| Session failure | BREM pre-check and controlled fallback; WORE pauses; AASF remains PDP |
| User cancellation | Cancel notification intent separately from business action |
| Restart | Reconcile pending/uncertain outbox using stable event identity |
| Partial external execution | Verify external state before any retry |
| Forged feedback/reference | Reject at authenticated owner boundary; never change authorization state |

## Tests and limitations

Added focused unit tests cover five-type P0 registry, arbitrary P0 rejection, request source/expiry, click non-approval behavior, informational feedback vocabulary, stable retry key, outbox value construction, OTP/identifier rejection, D44 suppression/quiet-hours constraints and notification-only cancellation. Verified in this editing environment: `compileall` passed; `pytest -q tests/test_prompt8_notifications.py` passed (11 tests); Alembic offline SQL generation reached revision `0007`. The full backend suite was attempted but cannot complete in this environment because `aiosqlite` and `asyncpg` are absent; PostgreSQL/RLS tests also require `TEST_POSTGRES_URL`. Install `backend/requirements-dev.txt`, rerun the full suite and Ruff, and run the migration/RLS tests against a disposable PostgreSQL database.

Not implemented or not verifiable in this repository: SREM delivery and callback authentication, CIMS provider adapters, Shared Job Runner dispatch, complete Section 16.2A fallback, live preference storage, real admin MFA/role provider, KMS backup/restore, identity-provider recovery/export/deletion propagation, DPDP legal review, and production database role/marker wiring. These remain explicit release gates.

## Hardening addendum — Prompt 8 completion pass (migration 0008)

This addendum supersedes earlier statements where they described a contract as only a data model. It records the additional repository-local implementation added after the first Prompt 8 ZIP.

### Additional code now present

- `backend/app/aasf/notification_outbox.py` provides transaction-staged AASF intent creation, dispatch-state transitions, UNCERTAIN handling with the same persisted idempotency key, consumer acknowledgement, quarantine, expiry, business-reference cancellation, supersession, and informational SREM feedback persistence. Every transition writes a structured user audit event in the same caller transaction. It does not dispatch or deliver notifications and contains no worker loop.
- SREM feedback now requires an injected `SREMFeedbackVerifier` protocol. AASF does not invent the SREM signature, envelope, or acknowledgement wire format. `FAILED_FINAL` is recorded as an error audit event and includes the notification priority/type when the corresponding intent exists.
- `p0_push_suppressed` has an explicit audit-staging helper. D44 quiet-hours bypass now requires a non-empty policy reference as well as the audited-bypass decision; it cannot override channel disable or OS permission denial.
- Notification type validation is default-deny for all unregistered identifiers, not merely for P0 assignment. The five separately registered identifiers remain the only currently enabled identifiers in this project.
- Notification navigation is limited to authenticated PENDING/APPROVED references with a future timezone-aware expiry. It never changes approval or action state.
- Consent grant and withdrawal are now append-only separate events with unique event identity. `backend/app/security/consent.py` records both the consent event and the user audit event transactionally.
- Structured audit records now have optional execution result, verification result, failure code, retention-until and retention-policy-version fields. Retention durations remain unresolved pending owner/legal policy.
- `backend/app/security/admin_access.py` adds a fail-closed admin authorization guard for provider-supplied grants, exact operation scope, AAL2/MFA, grant expiry, separation of duties, and independently approved emergency access. It deliberately does not invent the unresolved role taxonomy or claim a production identity-provider integration.
- `backend/app/security/backup_security.py` defines an encrypted-backup provider boundary and validates separated ciphertext/KMS references, authenticated-encryption algorithm family, integrity verification and separately approved isolated restore. No local key store or plaintext fallback is provided.
- `backend/app/security/privacy_lifecycle.py` defines fail-closed phishing-resistant recovery proof, fresh AASF/MFA authorization, session-revocation and export/deletion provider contracts. Deletion is not considered complete until downstream propagation is verified.
- Migration `20261208_0008_prompt8_hardening.py` extends outbox retry/quarantine/cancellation evidence, allows only trusted-marker outbox updates, adds immutable consent/admin evidence, supports separate consent withdrawal events, and adds structured audit execution/verification/retention fields.

### Current verification results

- Focused Prompt 8 notification/admin/privacy/backup tests: **18 passed**.
- Additional migration-history, model metadata and offline-migration smoke tests: **3 passed**.
- Python `compileall`: **passed**.
- PostgreSQL-dialect Alembic offline SQL generation through revision `0008`: **passed**.
- Full migration execution and full backend test suite: **not run to completion** because `aiosqlite` and `asyncpg` are not installed in this environment; package installation is unavailable here.
- Ruff: **not run** because Ruff is not installed.
- Live PostgreSQL RLS, trigger, concurrent sequence and migration-upgrade/downgrade tests: **not run**; a disposable PostgreSQL instance and `TEST_POSTGRES_URL` are required.

### Explicit remaining integration gates — not safely implementable from this upload alone

The uploaded project does not contain SREM, CIMS, WORE, BREM, Shared Job Runner, production admin role/MFA provider, KMS/HSM, or the UMCS/storage identity lifecycle implementations. Therefore this ZIP cannot truthfully claim these live integrations are complete:

1. SREM authenticated delivery, callback verification implementation, request acceptance/acknowledgement semantics, channel preferences, quiet-hours execution and notification storage.
2. CIMS provider adapters and provider tests.
3. Shared Job Runner dispatch of the AASF outbox; no second notification worker has been created.
4. Section 16.2A end-to-end duplicate suppression in WORE, BREM's live AASF pre-check and the controlled unavailable/timeout fallback. Existing AASF session ownership helpers are preserved, but WORE/BREM runtimes are absent.
5. Production admin role provider, role taxonomy, periodic access-review workflow and dedicated privileged DB writer role. The authorization guard is implemented but is not connected to a live provider.
6. KMS/HSM-backed backup creation, restore drills, key rotation and retention/deletion execution. Only the fail-closed provider contract/manifest validation is implemented.
7. Identity-provider recovery, global session revocation, UMCS/storage/downstream export and deletion propagation. Only provider contracts and fail-closed preconditions are implemented.
8. DPDP Act applicability, lawful basis, notice, grievance, retention schedule, processor contracts and cross-border review. These require the designated legal/DPO review; no compliance claim is made.
9. All `[VALIDATE WITH AASF]` decisions remain unresolved: source architecture enum, SREM envelope and acknowledgements, cancellation/supersession acknowledgement semantics, Section 16.2A fallback thresholds, Shared Job Runner envelope, approved D44 quiet-hours policy identifier, admin role taxonomy/emergency approver, and DPDP retention/deletion schedule.

**Release decision: HOLD** until the external owners, live database security tests and legal/DPO review sign off. Prompt 9 remains out of scope.
