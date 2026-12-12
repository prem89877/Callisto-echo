# AASF — Central Authorization & Risk Decision Point (Prompt 4)

AASF is the only policy decision point for controlled actions. The LLM, AISL and webpages
provide context/evidence only; none can return a permit. `authorize()` is deterministic and
fail-closed. WORE must call `AASFExecutionGateway.execute()` (or an equivalent server-side
wrapper) immediately before each side effect and must not expose a bypass path.

## Implemented boundaries

- Verified identity and resource ownership are required. The HTTP API derives identity from
  the verified Supabase token; body-supplied user IDs and approval evidence are forbidden.
- User grants persist the original instruction, authorized action set, flow, exact target and
  authorized parameters for one run/step; WORE cannot supply its own user scope.
- Exact action, flow, target, run, step and canonical parameter fingerprint are evaluated.
- Human approvals are stored against user/run/step/action/target/fingerprint with a short TTL;
  changed parameters do not match the approval.
- AISL signals are converted to policy evidence and never become authorization.
- Session status is resolved from the user's server-side BrowserProfile; non-active states
  block. Production deployments should wire a richer Session Health Monitor adapter.
- The Action Intent Ledger stores user-scoped intent/decision state in PostgreSQL with RLS.
- WORE execution is invoked only after a fresh AASF PERMIT. Missing AISL, ledger or session
  providers fail closed.
- Side-effect categories, risk levels and recovery suggestions are returned with decisions.

## HTTP contracts

- `POST /api/v1/aasf/grants`: authenticated, remote-session-verified AAL2 task grant that stores the
  original instruction, action scope, flow, exact target and authorized parameters.
- `POST /api/v1/aasf/approvals`: authenticated, remote-session-verified AAL2 explicit human approval
  for one exact action/target/parameter fingerprint; TTL 1–900 seconds.
- `POST /api/v1/aasf/decisions`: authenticated policy evaluation only; it never executes an
  action. Requires an injected trusted `app.state.aasf_aisl_provider`; otherwise returns 503.

Grant and approval routes require Supabase AAL2 step-up authentication. All routes require a configured database and user-scoped RLS session. A deployment must
inject the real AISL adapter, instantiate the database grant/approval/ledger/session adapters, and route every WORE side effect through the gateway. No AISL or
WORE runtime exists in this repository, so those external processes are integration contracts,
not falsely represented as already deployed services.

## Migration

Apply Alembic revision `20261207_0003_aasf_authorization` after revision `0002`. PostgreSQL
RLS and `auth.users` foreign keys scope grant, approval and intent rows to `auth.uid()`. The API role has no delete privilege.

## Decision semantics

`PERMIT`, `REJECT`, `REQUIRE_AUTHENTICATION`, `REQUIRE_HUMAN_APPROVAL`,
`REQUIRE_CLARIFICATION`, and `REQUIRE_USER_INTERVENTION` are the canonical states. Unknown
actions are CRITICAL. Unknown flows/actions default to human approval.

## Remaining deployment gates

A real AISL service, WORE worker integration, transactional execution-claim/complete ledger
updates, production Session Health Monitor signals, and live PostgreSQL/RLS integration tests
must be configured and verified before enabling side effects. The repository does not contain
those external runtimes; this implementation intentionally fails closed without them.

## Prompt 5: signed approvals and standing approvals

Flow: `POST /approvals` (PENDING) → `GET /approvals/{id}` → `POST /approvals/{id}/approve|reject|revoke`
with `{"parameter_fingerprint"}` (AAL2 + own-frontend Origin) → gateway verifies and consumes once.
Standing: `POST /standing-approvals`, `DELETE /standing-approvals/{id}`.
Tables (migration `0004`): `aasf_approval_records`, `aasf_standing_approvals`; history goes to the audit log.
The old `aasf_human_approvals` table is no longer read. Requires `APPROVAL_SIGNING_KEY`.
WORE must construct the gateway with `DatabaseApprovalProvider(session, key)` and `own_urls`.

Limitations: no approval screen in the frontend yet; no WORE runtime; the Origin check does not stop a
non-browser client holding the user's AAL2 token, so agents must never receive that token; self-target
blocking covers the requested target, not redirects; database lifecycle and triggers are not yet tested.

## Prompt 6: Action Intent Ledger and payment safety

Shared ledger: `app/ledger/`, table `action_intent_ledger` (migration `0005`).
`INTENDED -> SENT -> CONFIRMED | FAILED | UNKNOWN`; `INTENDED -> FAILED` (never sent);
`UNKNOWN -> CONFIRMED | FAILED` by verification only. Rows are kept; only account deletion removes them.
The gateway records before sending, and only a provider verifier sets the outcome. A retry after a
verified FAILED needs a new WORE step with fresh authorization.
A confirmed action cannot repeat in the same run; an unresolved one cannot repeat in any run.
API: `GET /ledger/actions`, `POST /ledger/actions/{id}/reconcile`.
Payments: the gateway stops at the payment boundary. `app/cims/razorpay_contract.py` is rules only.

Not implemented: provider verifiers, WORE wiring, recovery job for rows stuck in INTENDED/SENT after a
crash, user hand-off record for manual payments, payment transaction storage, Razorpay orders, checkout,
status fetch, webhook route, refund tracking, reconciliation job, sandbox tests, database tests.
The user's own database token can still make legal-looking ledger writes directly.

## Prompt 7: prompt injection, data protection, verification and threshold controls

See `docs/PROMPT_7_SECURITY_IMPLEMENTATION_REPORT.md` and `CALLISTO_ECHO_PROMPT7_MANUAL_CHECKLIST.md`.

- AISL owns threat detection, taint and sensitivity classification; NEIA supplies provenance; AASF independently enforces decisions; UMCS owns persisted classification and the logical Sensitive Vault.
- `AISLSignals` now carries granular threat categories and provenance. Missing/unavailable AISL remains fail-closed. Native Browser is not an independent prompt-injection authority.
- Canonical classification is PUBLIC / INTERNAL / CONFIDENTIAL / SECRET. EXTRA-SENSITIVE maps to SECRET; legacy SENSITIVE needs explicit semantic mapping.
- A6 verification endpoints create session-bound, single-use OTP challenges and absolute 30-minute verification records. Configure `SENSITIVE_VERIFICATION_HMAC_KEY` and inject `sensitive_verification_email_sender` before enabling eligible SECRET reads.
- A10 threshold policy has no seeded INR amount. Configure through the trusted `threshold_policy_authorizer`; absent configuration requires explicit human approval. Above-threshold orders cannot use Standing Approval.
- UMCS/KMS, real AISL/NEIA and email delivery remain deployment integrations, not falsely represented as bundled production services.

## Prompt 6: AISL security-rule evaluation and PEP boundary

`app/aisl/policy_evaluator.py` evaluates AISL-owned prompt-injection, taint, DLP,
threat, tool and content-security rules. It returns security outcomes/restrictions only; it is
not a PDP and cannot issue permissions. Its short-lived cache contains only AISL rule results.

`app/aisl/policy_enforcement.py` provides the AISL-side PEP. Its
`AASFExecutionGatewayClient` must wrap the trusted `AASFExecutionGateway`, not call
`app.aasf.pdp.authorize` directly. The PEP requires an AASF decision, checks request context,
and can only add restrictions. AASF denial/approval/clarification states are never overridden;
AISL quarantine/block/unknown and unsupported restrictive obligations fail closed. Only explicit
AASF-owned fresh-authorization/human-approval obligations may be satisfied by a fresh AASF PERMIT;
AISL taint/DLP/sensitivity restrictions remain enforced independently. The AASF gateway monotonically merges the trusted PEP's existing-contract security fields with its
own fresh AISL scan; risk/sensitivity never decrease and conflicting provenance is discarded.
The PEP's `permitted_for_execution` result is an enforcement check, not a permission token or grant. Any
side effect must still execute through `AASFExecutionGateway.execute()` and receive its fresh
AASF evaluation immediately before the effect.

Audit: migration `0013` adds `aisl_policy_evaluation_audit`; use the service-role-only
`SQLAlchemyAISLPolicyAuditSink` and a dedicated HMAC context-hash key. No raw prompts, tool
arguments or credential values are persisted. The TOML rules are Git-versioned; policy changes
require a reviewed code change, a policy-version bump and regression tests. OPA/Cedar are not
part of the MVP.

The final Shared Contracts document is not present in this source archive. The AISL-internal
`aisl-security-signal-v1` envelope is retained separately; only existing AASF contract fields
are mapped until the authoritative shared contract is supplied. The repository has no WORE
runtime, so runtime wiring and all manual integration checks remain deferred until Prompt 14
has completed the full AISL architecture. See `docs/aisl/PROMPT6_MANUAL_CHECKLIST.md`.
