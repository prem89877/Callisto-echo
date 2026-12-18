# CALLISTO ECHO — Prompt 8 Manual Deployment & Verification Checklist

Use with `docs/PROMPT_8_NOTIFICATION_SECURITY_REPORT.md`. Do not enable production side effects until applicable gates pass. Prompt 9 is intentionally out of scope.

## A. Source and migration
- [ ] Overlay only the delivered updated files onto the exact project revision used to create this ZIP.
- [ ] Confirm deployed schema is at revision `0006` before applying `20261208_0007_prompt8_notification_privacy.py and 20261208_0008_prompt8_hardening.py`.
- [ ] Back up the database; rehearse upgrade and downgrade in staging.
- [x] Run `cd backend && alembic upgrade head`. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]**
- [x] Verify all six Prompt 8 tables, indexes, unique/check constraints and RLS policies in PostgreSQL. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]**
- [ ] Confirm the notification type registry contains exactly the five D49 rows and no arbitrary P0-capable type.
- [ ] Verify authenticated/PostgREST clients cannot insert or mutate notification intents, delivery feedback, structured audit events, consent evidence or admin access evidence.
- [ ] Verify trusted backend-only inserts require transaction-local `app.aasf_internal_write` set through `attach_aasf_write_context()` only after authenticated user context; never expose that helper through PostgREST or user-callable RPC.
- [ ] Verify feedback and security audit append-only triggers reject UPDATE and DELETE.

## B. Notification ownership and payload
- [ ] Confirm AASF is the only confirmed approval/re-authentication notification request source.
- [ ] Confirm SREM owns delivery, channel selection, notification storage, delivery retries, quiet-hour handling and preferences.
- [ ] Confirm CIMS owns external provider adapters; no provider SDK or adapter is added to AASF.
- [ ] Validate schema v1.0 required fields: source architecture, opaque user reference, type, priority, safe title/message, opaque action reference, expiry, idempotency key and opaque business reference.
- [ ] Attempt payloads containing password, OTP, CVV, tokens, cookies, authentication secrets, full sensitive identifiers and execution parameters; ensure rejection/redaction.
- [ ] Verify sensitive details can be opened only in authenticated application context after fresh AASF authorization.
- [ ] Verify notification open/click and push quick action cannot approve, authorize or execute.
- [ ] Verify expired, rejected, superseded and resolved approvals remain non-actionable.
- [ ] Verify notification cancellation does not cancel the underlying action.

## C. Section 16.2A / integration
- [ ] Preserve existing AASF producer-owned outbox; do not create a second notification worker engine.
- [ ] Wire dispatch through the existing Shared Job Runner mechanics only.
- [ ] Confirm WORE does not create duplicate approval/re-authentication notices on WAITING_APPROVAL or WAITING_USER.
- [ ] Confirm BREM performs the AASF session-status pre-check before creating any session-related notification.
- [ ] Verify the controlled fallback for AASF unavailable/timeout with the AASF owner.
- [ ] Verify business_reference-based cancellation and supersession in `app/aasf/notification_outbox.py`; confirm only notification intents change and no business action is cancelled.
- [ ] Verify the outbox state machine records attempts, last/next attempt, UNCERTAIN, quarantine reason/time, acknowledgement, cancellation and supersession.
- [ ] Verify all outbox transitions stage a structured user audit event in the same transaction.
- [ ] Confirm business-state change and notification intent commit atomically when they share a database.
- [ ] On timeout, mark outcome UNCERTAIN and re-dispatch with the same logical idempotency key and a fresh authenticated envelope.
- [ ] Reconcile pending/uncertain rows after process restart without duplicate logical requests.
- [ ] Keep `[VALIDATE WITH AASF]` fallback thresholds and cancellation acknowledgement semantics unresolved until owner sign-off.

## D. Delivery feedback
- [ ] Accept only `ACCEPTED`, `PROVIDER_ACCEPTED`, `FAILED_FINAL`, `SUPPRESSED`, `EXPIRED`, `CANCELLED`.
- [ ] Verify feedback is informational only and cannot approve, reject, authorize or complete an action.
- [ ] Verify P0 `FAILED_FINAL` is visible in audit/operations monitoring.
- [ ] Verify forged, cross-user, replayed and unauthenticated SREM feedback is rejected.
- [ ] Verify AASF feedback ingestion uses the injected `SREMFeedbackVerifier`; never accept a client-supplied boolean as proof of SREM authenticity.
- [ ] Verify P0 `FAILED_FINAL` produces an error audit event and includes priority/type when the outbox intent is present.
- [ ] Keep SREM delivery tests with SREM and provider-adapter tests with CIMS.

## E. D44 / D49
- [ ] With push disabled explicitly, verify `p0_push_suppressed` audit evidence and informational SUPPRESSED feedback where applicable.
- [ ] With OS push permission denied, verify push remains suppressed.
- [ ] Verify in-app notification remains eligible when independently enabled.
- [ ] Verify no silent preference override and no automatic channel escalation.
- [ ] Verify protected action remains paused until normal AASF approval/authentication completes.
- [ ] Verify quiet-hours bypass requires both an audited-bypass decision and the approved non-empty policy reference; it only applies when push is otherwise allowed.
- [ ] Confirm exactly five separate P0 registry rows: `APPROVAL_REQUIRED`, `STANDING_APPROVAL_REQUIRED`, `REAUTH_REQUIRED`, `SECURITY_CRITICAL`, `ACCOUNT_SECURITY_CHANGE`.
- [ ] Confirm `ACCOUNT_SECURITY_CHANGE` has its own row; all five have maximum priority P0.
- [ ] Confirm unregistered types default to DISABLED and producers cannot assign P0 arbitrarily.
- [ ] Confirm AASF remains the sole PDP.

## F. Audit logging
- [ ] Map user commands, WORE run references, agent/browser actions, API calls, approvals, Standing Approval changes, payment/booking/cancellation operations, website responses, verification, errors, session expiry, recovery, ledger transitions, notification requests/feedback, security events and final outcomes.
- [ ] Verify structured event fields: event ID, user ID, architecture/source, run/step/action IDs, target, timestamp, parameters, approval reference, policy version, execution/verification result and failure information where applicable.
- [ ] Verify per-user event sequence uniqueness under concurrent writes; collisions must fail/retry rather than overwrite.
- [ ] Verify restricted write permissions, append-only semantics, secure timestamps, access logging, retention enforcement, RLS and backend authorization.
- [ ] Attempt cross-user reads and writes; verify denial.
- [ ] Confirm passwords, cookies, OTPs, CVVs and full payment credentials never appear in audit rows, application logs or traces.
- [ ] Confirm P0 `FAILED_FINAL`, cancellation, supersession, suppression and recovery events are auditable.

## G. Admin security
- [ ] Integrate a trusted admin identity/role provider; do not treat ordinary admin status as unrestricted access to all user data.
- [ ] Enforce role-based least privilege and separation of duties.
- [ ] Require MFA for privileged accounts and re-authentication for sensitive admin operations.
- [ ] Restrict user-information access to approved support/security purposes and minimum necessary fields.
- [ ] Require reason, actor, subject, operation, result, MFA evidence and timestamp for admin access events.
- [ ] Gate emergency access with explicit authorization, time limit, alerting and post-event review.
- [ ] Perform and record periodic access reviews.
- [ ] Verify `validate_admin_grant()` fails closed without provider-supplied grant, exact operation scope, AAL2/MFA, non-expired grant and separate emergency approver. Role taxonomy remains `[VALIDATE WITH AASF]`.
- [ ] Confirm admin access event table has no broad authenticated read policy.

## H. Backup, recovery and privacy
- [ ] Integrate a real `BackupSecurityProvider`; `validate_backup_manifest()` is only contract validation, not a KMS implementation.
- [ ] Encrypt backups with envelope encryption; store KMS/HSM keys separately from backup data.
- [ ] Restrict backup and restore roles; verify integrity and perform scheduled restore drills.
- [ ] Define backup retention and secure deletion/expiry handling, including key/data-key destruction where supported.
- [ ] Verify account recovery uses strong identity proof and documented MFA/passkey recovery controls.
- [ ] Verify session revocation and sensitive account-change notices.
- [ ] Record recovery audit events.
- [ ] Verify consent grant and withdrawal are separate append-only rows with distinct `consent_event_id` values via `app/security/consent.py`.
- [ ] Set retention policy versions and retention dates only after AASF/legal approval; no default retention duration is invented.
- [ ] Verify data export, deletion requests, deletion propagation and backup expiry across identity, UMCS, application storage and downstream processors.
- [ ] Obtain Indian DPDP Act applicability, notice, lawful basis, retention, grievance and processor/cross-border review from qualified legal/DPO owners; do not claim compliance from this code change.

## I. API contracts and failure tests
- [ ] Review versioned contracts in the Prompt 8 report; do not expose unresolved guessed endpoints or statuses.
- [ ] Confirm owner, caller, inputs, outputs, failure states, security boundaries and versioning for each contract.
- [ ] Test DB failure, SREM timeout, final delivery failure, approval expiry, session failure, authorization rejection, external-state uncertainty, restart, user cancellation and partial execution.
- [ ] Never retry irreversible operations without external-state verification.
- [ ] Never report success without verified evidence.
- [ ] Resolve every `[VALIDATE WITH AASF]` item with the named owner before production.

## J. Automated verification
- [ ] Install `backend/requirements-dev.txt`.
- [x] Run `cd backend && pytest -q tests/test_prompt8_notifications.py tests/test_prompt8_admin_privacy_backup.py`. **[18 Dec 2026, Termux PostgreSQL 18: passed inside the full run]**
- [x] Run `cd backend && pytest -q tests/test_migrations.py tests/test_migration_user_data.py` with `aiosqlite` installed. **[18 Dec 2026, Termux PostgreSQL 18: 23 passed on 17 Dec, and inside the full run]**
- [x] Run `cd backend && pytest -q`. **[18 Dec 2026, Termux PostgreSQL 18: full backend pytest 2172 passed, 8 skipped, 2 failed only because schema files were missing from `docs/verification/`; after copying them those two test files gave 18 passed (full suite not re-run)]**
- [x] Run `cd backend && ruff check app tests migrations`. **[17 Dec 2026, Termux MCP: `ruff check .` in backend passed (ruff 0.15.19)]**
- [x] Run live PostgreSQL migration/RLS/trigger tests; SQLite is not proof of PostgreSQL RLS. **[18 Dec 2026, Termux PostgreSQL 18: migration up/down, RLS tests and trigger blocking passed]**
- [ ] Run integration tests against SREM and Shared Job Runner; these are not included in this repository.
- [ ] Run CIMS provider tests in the CIMS repository.
- [ ] Review modified-file list and Prompt 8 implementation report.

## K. Sign-off
- AASF/security owner: ____________________ Date: __________
- SREM owner: ____________________________ Date: __________
- CIMS owner: ____________________________ Date: __________
- WORE/BREM integration owner: ____________ Date: __________
- Database/release owner: _________________ Date: __________
- Privacy/DPO/legal reviewer: _____________ Date: __________
- Production decision: PASS / HOLD

## L. Prompt 8 hardening verification
- [ ] Verify notification clicks require authenticated PENDING/APPROVED state and a future expiry; they never approve or execute.
- [ ] Verify all unregistered notification identifiers are rejected by the default-deny validator.
- [ ] Verify `security_consents` supports append-only grant/withdrawal history and UPDATE/DELETE triggers reject mutation.
- [ ] Verify audit schema includes execution result, verification result, failure code and optional retention policy/date fields.
- [ ] Verify privacy export/deletion reports completion only after all owner adapters return verified propagation evidence.
- [ ] Verify backup restore is blocked without integrity success and separate restore approval.

## M. Explicit implementation boundary
The supplied repository does not include live SREM, CIMS, WORE, BREM or Shared Job Runner runtimes. It also does not provide the production admin role provider/dedicated writer, KMS/HSM implementation, identity-provider recovery, full UMCS/storage export/deletion propagation or DPDP legal review. The added modules are fail-closed contracts/guards only for those boundaries, not completed external integrations. Keep production release on HOLD until the named owners sign off.
