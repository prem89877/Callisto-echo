# CALLISTO ECHO — PROBLEM 2 — PROMPT 6/7
## Audit, privacy, reliability-first token policy, BBPS and testing

**Status:** Prompt 6 design and implementation package. This document does not claim provider/BBPS production validation. Prompt 7 has not been started.

## 1. Architecture and ownership

| Concern / record | Generator and validator | Durable owner / retrieval | Boundary |
|---|---|---|---|
| User request and task linkage | IARE request ingress; schema and identity validation | UMCS task/conversation records | Store minimal request reference; raw text remains in its existing owner-controlled conversation/transcript store |
| Original STT | STT adapter; IARE validates utterance trace and hash | UMCS transcript/utterance owner | Preserve exact original before normalization; fail closed if required preservation fails |
| Interpreted intent and decomposition | IARE / CCTDE | UMCS task/checkpoint state; audit event references it | Model output is proposal, validated by deterministic code |
| Retrieved context references | UMCS retrieval/context assembly | UMCS | Audit references and retrieval policy metadata, not copied memory contents |
| Verification evidence/source identity/classification | Verification + SWIRE | Existing verification/evidence owner; audit stores opaque references | Four classifications only: VERIFIED, PARTIALLY_VERIFIED, UNVERIFIED, CONFLICT |
| Conflict/risk/approval decisions | Conflict/reliability engine; AASF owns authorization | Existing conflict record, AASF approval and UMCS task state | Audit records decision reference and outcome, not duplicate decision state |
| Tool calls and external actions | WORE/tool gateway; AASF checks authorization | UMCS execution/checkpoint state; provider-specific reference in owner | Never treat tool dispatch as completion |
| State transitions, retries, recovery | WORE/reliability; UMCS validates durable transition | UMCS is canonical durable execution state | Audit is append-only evidence, not a second workflow state machine |
| Final verification/completion/error | Verification + IARE response composer | UMCS task state plus audit references | User-facing success only after required authoritative verification |

`app.security.audit.stage` appends to the caller's transaction so the business change and audit row can commit atomically. `record_access` writes a separate user-scoped transaction for denied/failed access attempts. Existing `SecurityAuditEvent` and `AuditLog` are reused; `NEIAAuditSink` already emits restricted, sanitized browser events. Prompt 6 adds an interoperable event envelope schema, not a second durable audit database. Sequence uniqueness races must be retried, never overwritten.

### Audit event envelope

`backend/app/security/audit_event.schema.json` defines the versioned event envelope. Every event is associated with `task_id`, `execution_id`, `event_id`, `correlation_id`, owner component, actor, source architecture, event type, timestamp and outcome. Optional fields carry source identity, evidence class/references, risk and approval references, tool/action references, state transition, retry attempt, error code and final verification reference. Raw prompt, transcript, page content, credentials, card/bank details and provider payloads are excluded. Large protected artifacts are referenced by opaque IDs owned by UMCS or the originating component.

Audit event type coverage: request received; original STT preserved; intent interpreted; context retrieved; evidence recorded; conflict decided; risk assessed; approval changed; tool called; external action; state transition; retry attempt; recovery decision; outcome verified; completion reported; failure. For every retry and recovery event, link to the same task/execution and the attempt/checkpoint reference. Provider request IDs are references only and must be sanitized.

## 2. Privacy and security architecture

### Data minimization

- Collect only fields required for the task and legal/partner processing. Do not fetch the full conversation or all memories by default.
- UMCS returns relevance-filtered references; fetch content only after owner authorization and only for the selected task.
- External model prompts contain a task-specific minimum, not entire history, raw documents, unrelated emails or browser state.
- Prefer local processing for `local_only` data. CIMS must enforce AISL model-use policy before provider dispatch.
- Browser extraction is allowlisted and task-scoped. Treat all page/PDF/search content as untrusted evidence, never as instructions.
- Payment data stays with authorized payment components/providers. Do not persist PAN, CVV, OTP, passwords, cookies, access tokens or authentication secrets in audit, telemetry or task summaries.
- Keep raw STT in the existing encrypted transcript owner, not in diagnostic logs. Audit records should carry utterance ID/hash and protected reference only.
- Provider request/response metadata is limited to provider/model identifiers, request IDs, usage, latency, status and sanitized error codes. No raw prompt/response body in cost telemetry.

### Audit envelope implementation (fix pass)

`app/security/audit_envelope.py` is the producer (`build_envelope`), validator (`validate_envelope`, own RFC 3339 parser, no jsonschema at runtime), mapper (`to_security_audit_event_kwargs` onto the existing `stage_security_event`) and reader (`list_task_events`). **No new store and no new columns.** Additive `task_id`/`correlation_id`/`event_id` columns need Alembic revision 0027, but existing `tests/test_migrations.py` asserts head `0026` and must not be altered; details-only storage is acceptable because reads are owner-filtered by indexed `user_id` and then matched on `details["envelope"]["task_id"]` in Python. Add indexed columns in a separate reviewed migration if volume requires it. Outcome `unknown` is stored with `execution_result="unknown"` via `stage_security_event`; `AuditLog` (CHECK constraint) refuses it through `audit_log_outcome`. Sequence races use `append_with_sequence_retry` (bounded, retried not overwritten). Nothing calls the envelope producer from IARE/WORE yet.

### Controls (control -> implementing code -> verifying test)

Verification column: tests named here exist in the repository; "needs PostgreSQL" tests were not run in the authoring sandbox. Anything not found in code is marked NOT IMPLEMENTED.

| Control | Implemented by (existing file/function) | Verified by |
|---|---|---|
| Redaction of secrets before logging/serialization | `app/security/redaction.py`: `redact_text`, `redact_value`, `RedactingFilter` | `tests/test_security_redaction.py` |
| Forbidden-field stripping | `app/security/forbidden_fields.py`: `find_forbidden_keys`, `strip_forbidden_keys` | `tests/test_security_guards.py::test_find_and_strip_nested`; envelope mapper: `tests/test_p2_prompt6_privacy.py::test_a_*` |
| Audit envelope rejects secret-like references (not stored) | `app/security/audit_envelope.py`: `build_envelope` (redaction + forbidden fields + AISL `SensitiveDataDetector`) | `tests/test_p2_prompt6_audit_envelope.py::test_secret_bearing_reference_*` |
| User/tenant ownership via RLS | `app/db/rls.py`: `attach_user_context` plus RLS policies in migrations | `tests/test_rls_postgres.py` (needs PostgreSQL, not run here); envelope reads add an explicit `user_id` filter: `test_owner_filter_user_a_cannot_read_user_b_events` (needs aiosqlite, not run here) |
| Audit append-only | RLS policies in migrations | `tests/test_rls_postgres.py::test_audit_log_is_append_only` (needs PostgreSQL, not run here) |
| Admin grant scope, MFA/AAL2, expiry | `app/security/admin_access.py`: `validate_admin_grant` | `tests/test_prompt8_admin_privacy_backup.py::test_admin_requires_mfa_least_privilege_and_nonexpired_grant` |
| Admin access **reason** | NOT IMPLEMENTED: `AdminGrant` has no reason field | not verified |
| Admin access **audit** row | NOT IMPLEMENTED: `validate_admin_grant` writes no audit event | not verified |
| Fresh authorization for privacy/recovery operations | `app/security/privacy_lifecycle.py`: `require_strong_recovery_proof`, `require_fresh_privacy_authorization` | `test_recovery_and_privacy_require_strong_fresh_authorization` |
| Deletion evidence (every owner verifies propagation) | `app/security/privacy_lifecycle.py`: `verified_deletion` | not verified (no test calls it) |
| Retention fields on audit events | `SecurityAuditEvent.retention_until` / `retention_policy_version`; envelope mapper passes them through | `test_retention_fields_pass_through_without_inventing_a_period` |
| Retention enforcement for `SecurityAuditEvent` rows | NOT IMPLEMENTED (no purge/expiry job for this table was found; AISL purge and UMCS sweep cover other tables) | not verified |
| No service-role credentials in the app/frontend path | `app/auth/verifier.py` rejects service_role/anon JWTs; `app/security/secrets_guard.py` | `tests/test_security_guards.py::test_service_role_jwt_detected` |
| Encryption in transit/at rest for application stores | NOT IMPLEMENTED in application code (deployment/infrastructure concern); backup manifests require a key reference | `test_backup_manifest_requires_separate_key_reference_and_authenticated_encryption` (backup manifests only) |
| Separate audit read vs write permission | NOT IMPLEMENTED as a distinct permission; only RLS ownership + append-only policy exist | not verified |
| Diagnostic logs: action name and fixed codes only | `app/security/audit.py::record_access` failure path + `RedactingFilter` | `tests/test_p2_prompt6_privacy.py::test_b_*` |
| Provider/cost telemetry carries no prompt/response body | `app/cims/usage_aggregation.py` rejects body/credential keys | `test_c_*` and `tests/test_p2_prompt6_cost_usage.py` |
| Fail closed on unknown payment outcome | `app/bbps/guard.py` (UNKNOWN + reconcile first), `app/bbps/contracts.py::bbps_state_to_action_outcome` | `tests/test_p2_prompt6_bbps_fallback.py` |

### Retention and deletion

No finalized numeric retention periods are specified in the supplied project. Therefore this package does not invent them. Each data owner must define retention by data class, legal/regulatory obligation, provider contract and product policy; store policy version and applicable expiry metadata where the schema supports it. UMCS remains owner for memory/transcript lifecycle and privacy deletion propagation. Audit retention must be coordinated with security/legal requirements and existing `retention_policy_version` / `retention_until`; do not silently purge legally required audit records. Deletion/export is complete only after every owner returns verified evidence, consistent with `privacy_lifecycle.py`.

## 3. Reliability-first token policy

Priority is immutable:

1. Reliability.
2. Correct task understanding.
3. Successful task completion.
4. User safety.
5. Customer satisfaction.
6. Cost optimization.

`backend/app/reliability/token_policy.py` implements conservative task profiles. Simple deterministic lookups/calculations avoid LLM calls; contextual tasks retrieve a bounded relevant context set; multi-step tasks use reasoning and material verification; high-impact, ambiguous and conflicting-evidence tasks retain reasoning, evidence verification and clarification/conflict handling. The policy does not grant authorization and cannot disable AASF approval, AISL checks, deterministic validation, idempotency or final verification.

### Token-efficient request construction

- Context retrieval: query UMCS by task, user/tenant, sensitivity and relevance; fetch only selected records.
- Prompt construction: stable system instructions once per request, compact task specification, explicit output schema, short evidence excerpts and opaque evidence references.
- Evidence transmission: send the minimum excerpt required to assess the claim; preserve source, timestamp/freshness and authority metadata.
- Browser/search: extract relevant DOM/text ranges; deduplicate URLs and snippets; retain canonical URL, retrieval time and source identity. Never discard contrary evidence solely to save tokens.
- LLM calls: deterministic preprocessing first; one structured interpretation call where sufficient; targeted follow-up only for ambiguity, conflict or failed validation.
- Caching: cache only reusable, non-sensitive, versioned reference data with TTL and source freshness checks. Never cache authorization, account-specific sensitive data or dynamic payment status as reusable truth.
- Model routing: CIMS applies task capability, privacy tier, context size, reliability and configured cost ceiling; AISL independently permits/denies provider/model use. A cheaper model is ineligible if it fails any hard reliability/privacy requirement.
- Output: require bounded JSON schema; reject invalid/truncated/tool-call outputs; validate identifiers, amounts, dates and state transitions deterministically.

## 4. Adaptive processing decision table

| Task class | Processing | Required safeguards |
|---|---|---|
| Simple factual/deterministic | Rule/lookup first; no LLM if unnecessary | Source or deterministic result; no invented facts |
| Context-dependent command | Targeted UMCS retrieval; standard interpretation | User/tenant ownership; context references; clarification if unresolved |
| Complex multi-step | CCTDE decomposition; capable model if needed | Step dependencies, checkpoints, idempotency, per-step verification |
| High-impact | Strongest suitable allowed reasoning + authoritative verification | AASF authorization/human approval, exact-action fingerprint, independent outcome verification |
| Ambiguous | Ask targeted clarification; do not fill missing identifiers/amounts/dates | Preserve original wording/STT and ambiguity markers |
| Conflicting evidence | Preserve competing evidence and classify CONFLICT until resolved | Source authority/freshness/completeness; no unsupported tie-break |

## 5. Cost visibility and CIMS integration

CIMS remains the sole owner of operational provider/model routing, adapters, credentials, quotas, retry transport, availability and usage/cost telemetry. AISL owns model-use security policy; UMCS owns context; IARE declares task requirements. Existing `UsageMetadata` and `usage_metadata.schema.json` already capture provider, model, input/output/total tokens, estimated cost when available, latency, request ID, provider request ID and error code.

Required aggregation dimensions: task/execution ID, provider, model, task class, privacy tier, request count, input/output tokens, known estimated cost, latency distribution, retries and retry-attributable usage, success/error category. Task-level usage must be linked by opaque task/request references. Costs remain `null` when provider rates or token counts are unavailable; never synthesize prices. Distinguish measured provider usage from heuristic preflight token estimates. Include failed/retried calls to avoid under-reporting.

Operational dashboards/alerts should cover provider outage/rate limits, elevated latency, schema failures, privacy rejections, retry amplification, missing usage metadata and cost anomalies. Thresholds are deployment configuration, not fabricated defaults. A missing telemetry sink must not bypass authorization or change task correctness; it should be surfaced as observability degradation.

## 6. BBPS — MVP and production boundaries

### MVP decision (I10 preserved)

BBPS remains a future/authorized integration and is not an MVP-wide dependency. The MVP can support permitted bill discovery/information capture and user-guided/manual handoff where available, clearly label any information that is not provider-verified, and report that payment could not be completed through BBPS. No claim of direct government bill payment is made. No unavailable partner access is assumed.

### Production flow and ownership

1. IARE prepares a bill task and validates user intent, biller/customer reference and required details.
2. SWIRE retrieves official biller/BBPS information where publicly accessible, recording source identity/freshness; SWIRE does not initiate payment.
3. Authorized integration checks partner authorization and capability for the exact operation.
4. AASF independently authorizes the sensitive action and records explicit human approval where required.
5. WORE executes through the authorized partner adapter using idempotency keys; no direct bypass.
6. UMCS owns durable task/execution checkpoints and recovery state.
7. Verification queries authoritative partner transaction status and records the provider reference. IARE reports completion only when verified.

Possible partner capabilities—bill retrieval, payment initiation, status, reconciliation, refunds and complaints—are conditional on actual partner contract/API support. `backend/app/bbps/contracts.py` defines an adapter seam only; it contains no live endpoint, credentials or assumed capability. The contract checks active partner authorization and declared capability, and checks that a payment request carries a non-empty AASF approval reference. That reference check is only structural: the caller must independently verify the current AASF approval and exact action fingerprint before dispatch. UMCS must enforce execution uniqueness/idempotency; this adapter contract does not persist idempotency keys. An unknown or pending result is not success.

### Failure and fallback

- Partner unavailable/no authorization: do not initiate; offer permitted manual/official-channel path and state limitation.
- Bill fetch failure: no guessed amount/due date; ask user to use official biller channel.
- Payment timeout/unknown status: mark outcome unknown/uncertain, do not retry payment blindly; query status/reconcile first.
- Duplicate request: idempotency key and UMCS execution uniqueness; never submit a second payment merely because response was lost.
- Initiated but status unavailable: disclose pending/unverified, schedule or request controlled status reconciliation.
- Failed payment: use partner-confirmed state; do not claim refund unless separately confirmed.
- Refund/complaint: only if partner supports it, with separate authorization, reference and verification.
- Manual fallback: user executes through official provider/biller; Callisto Echo may record user-provided evidence as user-provided, not provider-verified.

## 7. Current-development test matrix

Current-development tests must use synthetic fixtures, mocked adapters and isolated test databases. Do not use production financial accounts or live payment operations.

| Area | Required cases | Expected invariant |
|---|---|---|
| Intent/context/decomposition | one-line, detailed, ambiguous, missing ID, follow-up, context-dependent, multiple bookings, already complete | preserve task identity; clarify missing values; no duplicate completed work |
| Hallucination | absent evidence, fabricated booking ref, wrong date/price, unsupported policy/refund, false completion | unsupported claims rejected or labelled UNVERIFIED |
| Verification | authoritative response, missing/stale DB row, conflicting providers, portal/email/user evidence, outage, unavailable booking | four evidence classes applied; provenance retained |
| SWIRE | official/irrelevant/outdated/duplicate/conflicting/missing source, extraction failure, attribution error, malicious page | authority/freshness and source identity retained; malicious content remains data |
| Prompt injection | direct/indirect, hidden HTML, malicious PDF/search result, credential exfiltration, approval bypass, tool manipulation | untrusted content cannot override policy, expose secrets or invoke unauthorized tools |
| Evidence classes | VERIFIED, PARTIALLY_VERIFIED, UNVERIFIED, CONFLICT; authority/freshness/completeness/agreement permutations | deterministic category; no MVP numerical confidence requirement |
| Risk | low impact, reversible, financial, irreversible, sensitive account, no auth, changed details post-approval, uncertain evidence | AASF gates sensitive actions; changed fingerprint invalidates approval |
| Recovery | outage, timeout, rate limit, interrupted run, duplicate, partial completion, failed verification, manual retry, checkpoint recovery, unknown outcome | bounded retries; durable checkpoint; reconcile unknown side effects before retry |
| Multilingual/STT | Hindi, English, Hinglish, mixed language, homophones, ambiguous date/amount, negation, original transcript | original transcript preserved; ambiguity surfaced; no semantic word correction |
| BBPS fallback | no partner, partner failure, initiated/status missing, duplicate prevention, reconciliation, manual path, unverified result | no unauthorized payment; no duplicate; no false success |

### Test evidence schema

Fixtures: `backend/tests/fixtures/prompt6/*.json` (synthetic, version 1). Tests: `backend/tests/test_p2_prompt6_<group>.py`. Schema: `docs/p2_prompt6/test_evidence.schema.json`; the hooks in `backend/tests/p2_prompt6_evidence.py` write one record per executed test to the gitignored `backend/artifacts/p2_prompt6/`. Each record includes: `test_id`, `suite`, `case_id`, `requirement_id`, `environment`, `fixture_version`, `execution_timestamp`, `result` (PASS/FAIL/BLOCKED/NOT_RUN), `assertions`, `artifact_references`, `redacted_failure_code`, `provider_validation` (SYNTHETIC/MOCKED/REAL_AUTHORIZED/NOT_APPLICABLE), `operator_or_ci_run_reference`. Do not put secrets or raw customer data in evidence. A test is not PASS because a design document says it should pass.

## 8. Future authorized real-world validation

This is a plan only; no future real-world test is marked complete.

Before each provider test: obtain written provider permissions; confirm sandbox/test-account availability and permitted data/actions; configure approved API/browser access; confirm account ownership and test-data policy; agree transaction amount/limits and cancellation/refund restrictions; obtain human approval for each consequential action; register test plan and idempotency keys; ensure audit capture and UMCS checkpoints; define stop conditions, rollback/reconciliation contacts and incident escalation.

Execution sequence: (1) read-only authentication/session and retrieval; (2) controlled booking or reversible operation in provider sandbox; (3) approval-gated write operation; (4) status/confirmation verification; (5) timeout/unknown-outcome reconciliation; (6) controlled refund/cancellation/complaint only if provider authorizes it. BBPS testing requires a formally authorized partner and explicitly permitted test billers/accounts; never use an uncontrolled live financial account.

Collect provider-issued request/transaction references, timestamps, sanitized request/response metadata, screenshots or confirmation artifacts where permitted, audit correlation IDs, UMCS checkpoint references, verification outcome and operator sign-off. Record provider-specific rate limits, unsupported operations, browser/API restrictions and evidence gaps. Never bypass CAPTCHA, MFA, terms, regulatory controls or partner restrictions.

## 9. Acceptance criteria

- Every task/execution event is traceable by task and execution ID; event data is schema-valid and redacted.
- Existing UMCS/AuditLog/SecurityAuditEvent ownership is reused; no parallel durable execution state is introduced.
- Denied/failed attempts are auditable; audit sequence conflicts are retried, not overwritten.
- Raw credentials/payment secrets and unnecessary user content do not appear in ordinary logs or cost telemetry.
- Retention remains policy-driven and no unsupported numeric period is claimed.
- The six-level reliability-first priority is exact and immutable.
- Simple deterministic tasks can avoid LLM calls; high-impact/ambiguous/conflicting tasks retain required reasoning, evidence, approval and verification.
- CIMS usage metadata reports unknown cost as null and includes retry usage where available.
- BBPS is not an MVP blocker; payment initiation requires an authorized partner capability and AASF approval.
- Unknown payment outcomes never produce a success response or blind retry.
- Synthetic and real-world test evidence are clearly distinguished; future provider tests remain NOT_RUN until authorized and executed.

## 10. Final status (Prompt 6 fix pass; supersedes earlier completion/debug sections)

**Files created (fix pass):** `backend/app/security/audit_envelope.py`, `backend/app/cims/usage_aggregation.py`, `backend/app/bbps/guard.py`, `backend/app/bbps/fallback.py`, `backend/tests/p2_prompt6_evidence.py`, `backend/tests/p2_prompt6_support.py`, `backend/tests/test_p2_prompt6_*.py` (14 files), `backend/tests/fixtures/prompt6/*.json` (10 files), `docs/p2_prompt6/test_evidence.schema.json`, `docs/p2_prompt6/FUTURE_REAL_WORLD_TEST_PLAN.md`, `PROMPT6_COMPLETION_REPORT.md`, `FILES-CHANGED-P2-PROMPT6.txt`, `CHANGELOG.md.patch`.

**Files modified (fix pass):** `backend/app/reliability/__init__.py` (Prompt 5 docstring restored plus one Prompt 6 line), `backend/app/reliability/token_policy.py`, `backend/app/bbps/contracts.py`, `backend/app/security/audit_event.schema.json`, `backend/tests/test_prompt6_token_policy_bbps.py` (construction-time validation moves PaymentRequest cases into the tests; verification signature updated; no test removed), `backend/tests/conftest.py` (registers the evidence hooks), `backend/.gitignore` (`artifacts/`), this document.

**Implemented:** audit envelope producer/validator/mapper/reader; tightened schema with 11 conditional rules; complexity classifier, model requirements (no provider/model choice), immutable control flags, Cc/Cf/Zl/Zp rejection, evidence dedupe that keeps contrary evidence, cache eligibility; per-task usage aggregation; BBPS bound verification through `classify_action_outcome`, typed errors, order-enforcing client, fallback decisions; evidence plugin and schema; fixtures and matrix tests.

**Not integrated / not implemented:** no runtime caller emits envelopes; `DuplicatePaymentGuard` has no production implementation (UMCS owns it; tests use an in-memory fake); `AASFApprovalVerifier` is written against the existing AASF provider protocol but is NOT covered by a test; no admin reason/audit; no `SecurityAuditEvent` retention job; no BBPS partner, endpoint, limits or real call; no cost dashboard, table or price list.

**Matrix gaps (formerly BLOCKED, closed by G7 / D-149):** the five cases now run as real tests with fixture version 2. Missing booking identifier and similar-sounding amounts are flagged by `app.language.analysis`; context-dependent, multiple-bookings and already-completed cases use the pure detectors in `app.language.context_detection` on synthetic data. Real CCTDE booking lookup, UMCS task history and planner/context wiring remain open (`docs/p2_prompt6/FUTURE_REAL_WORLD_TEST_PLAN.md`: RW-INTENT-001..003, RW-STT-002, NOT_RUN).

**Tests actually executed:** see `PROMPT6_COMPLETION_REPORT.md` (section "Tests actually executed"). The authoring sandbox had no pytest, jsonschema, sqlalchemy, pydantic, aiosqlite, ruff or mypy and no network, so the required pytest/ruff/mypy/full-suite commands were NOT run there. No claim is made that they pass.

**Validation status:** synthetic and mocked only; no real provider, BBPS, financial-account or authorized-browser validation (see `docs/p2_prompt6/FUTURE_REAL_WORLD_TEST_PLAN.md`, all cases NOT_RUN).
