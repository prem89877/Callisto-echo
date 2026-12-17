# Problem 2, Prompt 5/7: Conflict Resolution, Failure Recovery, Risk and Output Validation

Status: components implemented and unit tested. **NOT INTEGRATED** into any runtime caller.
Prompt 6 not started. Code lives in `backend/app/reliability/`.

---

## 1. Ownership matrix (I4 / I5 finalized)

| Component | Owns | Must NOT do |
|---|---|---|
| **AISL** | Security validation, prompt-injection defense | Authorize actions, own workflow state |
| **AASF** | Final risk assessment and authorization (`aasf/risk.py`, `aasf/pdp.py`) | Execute workflow, store state |
| **IARE** | Task understanding, preparation, verification reasoning, recovery requirements | Authorize critical actions |
| **WORE** | Workflow execution and **execution-state transitions** | Persist durably by itself, authorize |
| **UMCS** | **Durable** execution-state storage, memory and context persistence | Decide transitions |
| `app/reliability` | Pure, side-effect-free gates (conflict, retry, failure, recovery, outcome, output checks) | Dispatch, persist, authorize, transition state |

### 1.1 WORE / UMCS / IARE execution-state ownership

| Concern | WORE | UMCS | IARE |
|---|---|---|---|
| Run / task state transitions | **Owns** | Stores result | Reads only |
| Durable storage of state, checkpoints, retry count | Calls with CAS | **Owns** | No |
| Completed / pending / failed steps | Updates | Persists | Reasons about them |
| External action identifiers, idempotency info | Writes at dispatch | **Persists** | Reads for verification |
| Verification evidence | Attaches | Persists | **Produces reasoning** |
| Recovery requirements | Executes plan | Supplies state | **Defines requirements** |
| Approval status | Records AASF result | Persists | Never grants |
| Error details / recovery status | Sets | Persists | Interprets |

---

## 2. Conflict Resolution architecture

Entry point: `reliability/conflicts.py::resolve_domain_claims()`. Authority is taken from
`verification/authority.py::RULES` (never caller-supplied) and decided by
`verification.engine.decide`.

Evaluation order (all must pass, otherwise status is not RESOLVED):

1. Source kind must exist in the domain rule.
2. Entity match (`entity_key`) and fact match (`fact_key`).
3. Fact ownership (`fact_owner`) must agree.
4. Freshness: `observed_at` within `max_age` (or `consequential_max_age`), `as_of <= now`.
5. Status value must be a recognised status for the domain.
6. Evidence quality: weak evidence blocks consequential facts.
7. Authoritative source decides; older/newer legal transitions are not conflicts.
8. Independent corroboration counted via `corroboration_group`.

Unresolved result: `CONFLICTING` or `INSUFFICIENT`, `value = None`,
`requires_manual_verification = True`. Dependent unsafe actions stay blocked.

### 2.1 Domain-specific source-authority matrix

`#n` = priority (1 = highest). `*` = authoritative source (can verify on its own).
Non-authoritative sources can never override an authoritative one.

| Domain | Authority order | Allowed statuses | Max age | Consequential max age |
|---|---|---|---|---|
| `booking_status` | provider_api #1\*, auth_portal #2\*, confirmation_message #3, user_evidence #4 | pending, confirmed, cancelled, completed | 5 min | 60 s |
| `refund` | payment_gateway_api #1\*, provider_api #2\*, auth_portal #3\*, confirmation_message #4, user_evidence #5 | not_initiated, initiated, processed, failed | 1 h | 60 s |
| `payment` | payment_gateway_api #1\*, auth_portal #2\*, confirmation_message #3, user_evidence #4 | pending, success, failed, reversed | 5 min | 60 s |
| `cancellation` | provider_api #1\*, auth_portal #2\*, confirmation_message #3, user_evidence #4 | requested, cancelled, rejected | 5 min | 60 s |
| `policy` | official_web #1\*, provider_api #2\*, user_evidence #3 | free-form text | 24 h | 1 h |
| `grocery_order` | merchant_api #1\*, auth_portal #2\*, confirmation_message #3, user_evidence #4 | placed, confirmed, delivered, cancelled | 2 min | 60 s |
| `utility_bill` (BBPS / biller) | biller_api #1\*, auth_portal #2\*, confirmation_message #3, user_evidence #4 | unpaid, overdue, paid | 15 min | 60 s |

Mapping to the prompt examples:

| Prompt example | Domain rule | Preferred source |
|---|---|---|
| Flight booking status | `booking_status` | Booking provider / airline API |
| Refund status | `refund` | Payment gateway, then booking provider |
| Cancellation policy | `policy` | Official airline / provider website, then provider API |
| Bill payment | `utility_bill` | Authorized biller / BBPS status |
| Grocery order | `grocery_order` | Authorized ordering platform's order record |

Freshness limits are proposed defaults. **Requires technical validation / product-owner confirmation.**

### 2.2 Conflict situations

| Conflict | Handling |
|---|---|
| User DB vs provider API | Provider API wins only if authoritative, fresh and entity-matched; user DB is `user_evidence` (lowest) |
| Two provider APIs | Ranked by domain priority; equal-rank disagreement = `CONFLICTING` |
| Official vs secondary website | Official web outranks; secondary sources are not in the rule, so ignored |
| Older vs newer record | Legal transition pair (older>newer) is not a conflict; illegal pair is |
| Cached vs live | Cached beyond `max_age` is dropped as not fresh |

### 2.3 Conflict logging schema

Built by `build_conflict_record()`; validated by `conflict_record.schema.json`.

| Field | Meaning |
|---|---|
| `conflict_id`, `task_id`, `run_id`, `action_id` | Identity and binding |
| `fact_key`, `entity_key` | What was disputed |
| `claims[]` | `source_id`, `source_kind`, `value_digest` (HMAC-SHA256, raw value never stored), `authority_rank`, `fact_owner`, `observed_at`, `as_of`, `evidence_ref` |
| `status` | resolved / conflicting / insufficient |
| `decision_reason` | Reason code from engine |
| `resolution_decision`, `reviewer_id`, `policy_version` | Manual review fields (null until reviewed) |
| `verification_status` | `verified` or `pending_manual_review` |
| `created_at` | Timestamp |

---

## 3. Failure classification

| FailureKind | Class before dispatch | Recovery |
|---|---|---|
| LLM_OUTAGE | dependency_unavailable | bounded retry or approved fallback |
| TIMEOUT | timeout_before_dispatch | bounded retry |
| RATE_LIMIT | rate_limit | retry after backoff / provider Retry-After |
| MALFORMED_OUTPUT | invalid_response | reject output, never use it |
| SEARCH | dependency_unavailable | bounded retry, report unknown |
| BROWSER | transient | new session and revalidate |
| DATABASE | dependency_unavailable | do not dispatch without durable state |
| PAYMENT_PROVIDER | dependency_unavailable | bounded retry |
| BOOKING_PROVIDER | dependency_unavailable | bounded retry |
| NETWORK | transient | bounded retry |
| PARTIAL_COMPLETION | outcome_uncertain | reconcile each step |
| INVALID_REQUEST | invalid_request | fix input (non-retryable) |
| AUTHORIZATION | authorization | ask AASF / user (non-retryable) |
| POLICY | policy | stop (non-retryable) |
| UNKNOWN | permanent | manual review |

**Rule:** if the request was dispatched and has a side effect, any failure other than a
provider refusal (rate limit, invalid request, authorization, policy) becomes
`outcome_uncertain` -> `reconcile_before_retry`.

Retryable classes: `transient`, `rate_limit`, `timeout_before_dispatch`, `dependency_unavailable`.

---

## 4. Manual retry workflow

1. Load persisted state + version (WORE via UMCS `RetryStatePort.load`).
2. Keep all completed subtasks and checkpoints.
3. Reconcile with provider: was the previous attempt applied? (`APPLIED` / `NOT_APPLIED` / `STILL_UNKNOWN`).
4. `assess_retry(...)` returns eligibility and the new state to persist.
5. WORE persists returned state with compare-and-set.
6. Wait for `retry_not_before` (backoff, settle time, provider Retry-After).
7. Re-authorize with AASF (approval must still match action details).
8. `RetryState.begin()`, dispatch using the same idempotency key.
9. Verify resulting external state (section 9) before reporting success.

### 4.1 Retry state machine

```mermaid
stateDiagram-v2
  NOT_ATTEMPTED --> IN_PROGRESS
  IN_PROGRESS --> COMPLETED
  IN_PROGRESS --> RETRYABLE_FAILURE
  IN_PROGRESS --> TERMINAL_FAILURE
  IN_PROGRESS --> UNCERTAIN
  UNCERTAIN --> COMPLETED
  UNCERTAIN --> RETRYABLE_FAILURE
  UNCERTAIN --> TERMINAL_FAILURE
  RETRYABLE_FAILURE --> IN_PROGRESS
```

### 4.2 Retry policy

| Element | Implementation |
|---|---|
| Eligibility | `assess_retry()`; only retryable classes, or reconciled NOT_APPLIED |
| Limit / count | `RetryState.max_retries` (default 2), `retry_count`; `retry_limit_reached` |
| Backoff | `backoff_seconds()` exponential, capped 30 s, provider Retry-After never shortened |
| Settle time | 30 s after NOT_APPLIED (**needs technical validation**) |
| Timeout | Per-request timeout set by WORE/provider adapter (**needs technical validation**) |
| Reason | `last_retry_reason` |
| Checkpoint | Persisted by WORE/UMCS |
| Terminal | `TERMINAL_FAILURE`; no infinite retries |

---

## 5. Idempotency architecture

| Mechanism | Source |
|---|---|
| Stable task / action IDs | `task_id`, `action_id` |
| Idempotency key | `stable_idempotency_key(task_id, operation)` = SHA-256 of unambiguous JSON |
| External reference storage | Provider reference kept in execution state `external_actions` |
| Action-state check | `app/ledger` states INTENDED -> SENT -> CONFIRMED / FAILED / UNKNOWN |
| Duplicate submission detection | Ledger `DuplicateAction` |
| Interrupted request | SENT / UNKNOWN rows are **reconciled, not resent** |

Provider **without** reliable idempotency support: never re-dispatch on timeout. Run
verification-before-retry: query the provider for the resulting state, bind it to this
action's identifiers, and only if NOT_APPLIED (after settle time) allow re-dispatch.
Still unknown -> stay `UNCERTAIN`, ask user for manual verification.

---

## 6. Durable execution-state contract

Schema: `execution_contract.schema.json` (WORE-owned state, UMCS-stored).
Fields: task_id, run_id, subtask_id, current_state, completed_steps, pending_steps,
failed_steps, retry_count, checkpoints, external_actions (identifiers + idempotency),
verification_evidence, approval_status, error_details, recovery_status, state_version
(CAS), owner_user_id, updated_at. `state_owner = WORE`, `storage_owner = UMCS` are constants.
The concrete WORE state names are a pending contract (not fixed here).

## 7. Task recovery workflow

1. Retrieve persisted execution state (UMCS).
2. Identify completed and pending steps (`plan_recovery`).
3. Check interrupted external actions: SENT / UNKNOWN -> `reconcile` bucket.
4. Revalidate relevant records (re-run conflict resolution on fresh data).
5. Restore valid checkpoints.
6. Reassess permissions and approval with AASF.
7. Resume only `eligible` steps; `blocked` need `assess_retry` or manual action.
8. Verify the final outcome (section 9).

Never restart the whole task blindly.

---

## 8. Risk classification framework and AASF approval workflow

Risk is deterministic and application-side (`aasf/risk.py`). LLM output is only a signal.
Unknown action = `CRITICAL`. **No new numeric thresholds are defined here**; any numeric
amount or limit requires technical validation.

| Level | Typical actions | Behavior |
|---|---|---|
| LOW | search, policy retrieval, status check, summary | Read-only; no approval |
| MEDIUM | cart build, itinerary prepare, drafts, temporary hold | Reversible; AASF decides, notification/confirmation as configured |
| HIGH | final booking, final cancellation, refund acceptance, address change, official complaint submission, claim submission | Explicit action-specific approval |
| CRITICAL | payment execution, bill payment, high-impact financial op, non-refundable cancellation, unknown action | Explicit approval; payments follow the MVP boundary (user pays on merchant page) |

Risk factors evaluated: financial impact, irreversibility, legal significance, user impact,
data sensitivity, external side effects, uncertainty, evidence quality, authorization.
Uncertainty or weak evidence blocks resolution of consequential facts; it does not change the AASF level.

### 8.1 Approval policy

| Operation | Approval |
|---|---|
| Payments / bill payments | Explicit, action-specific (CRITICAL) |
| Cancellations | Explicit (HIGH; CRITICAL if non-refundable) |
| Bookings | Explicit (HIGH) |
| Refund-related actions | Explicit (HIGH) |
| Government / official complaints | Explicit (HIGH, legal) |
| Sensitive account changes (address) | Explicit (HIGH) |
| Other consequential external ops | Unregistered = CRITICAL |

Approval must be explicit, task-associated, action-specific, valid for the operation and
**revalidated when action details change** (`parameter_fingerprint` of action + target +
parameters; also expiry). IARE never authorizes.

```mermaid
sequenceDiagram
  WORE->>AASF: authorize(action, target, parameters)
  AASF-->>WORE: permit, approval required or reject
  AASF->>User: approval request
  User-->>AASF: action-specific, expiring approval
  WORE->>Provider: dispatch only on permit
  WORE->>Verification: read resulting state
  Verification-->>WORE: evidence, conflict or unknown
```

---

## 9. Output Validation Engine and Action Completion Verification

### 9.1 Action outcome classification (`outcomes.py`)

| Outcome | Meaning |
|---|---|
| requested | User/IARE asked |
| authorized | AASF permitted |
| dispatched | Sent to tool/API |
| acknowledged | Provider acknowledged (ambiguous) |
| externally_verified | Authoritative provider state retrieved, matches expected, bound to this action |
| partially_completed | Some steps done |
| failed | Confirmed rejection (not timeout) |
| unknown | Cannot determine; uncertainty preserved |

HTTP success, LLM success text, dispatch, or an ambiguous acknowledgment never produce `externally_verified`.

### 9.2 Completion verification sequence

```mermaid
sequenceDiagram
  participant W as WORE
  participant A as AASF
  participant P as Provider/Tool
  participant V as Verification
  participant U as UMCS
  participant O as Output Validator
  W->>W: 1 validate action request
  W->>A: 2 authorize
  A-->>W: permit
  W->>P: 3 execute (idempotency key)
  P-->>W: 4 provider response
  W->>V: 5 fetch resulting external state
  V-->>W: actual state + evidence
  W->>W: 6 compare expected vs actual
  W->>U: 7 persist evidence + execution record
  W->>O: 8 draft user message
  O-->>W: valid only if verified evidence bound to task/action
  W-->>User: report completion
```

### 9.3 Output validation checks (`validate_user_output`)

Completion claim requires `EXTERNALLY_VERIFIED` and evidence refs; every factual claim
(amount, date, field) must match verified evidence bound to this task and action;
unresolved conflicts must be disclosed; unknown must not be presented as fact; sensitive
data scan (unknown scan = fail).

---

## 10. JSON schemas (`backend/app/reliability/`)

| File | Purpose |
|---|---|
| `execution_contract.schema.json` | Durable execution state |
| `conflict_record.schema.json` | Conflict log record |
| `retry_assessment.schema.json` | Retry assessment record |
| `action_outcome.schema.json` | Action outcome (`externally_verified` requires provider_reference + evidence_refs) |

## 11. Test matrix and acceptance criteria

`backend/tests/test_prompt5_reliability.py`

| Area | Test | Acceptance criterion |
|---|---|---|
| Authority order | test_gateway_beats_user_evidence_in_any_order | Result independent of claim order |
| Unsafe resolution | test_unsafe_claims_do_not_resolve | Unknown status, non-authoritative, stale, disagreeing -> no value |
| Weak evidence | test_weak_consequential_evidence_blocked | Weak evidence never resolves consequential fact |
| Conflict logging | test_conflict_record_matches_schema_and_hides_values | Schema valid; raw values not stored |
| Safe retry | test_not_applied_returns_persistable_state_after_backoff, test_not_applied_keeps_non_retryable_cause, test_reconcile_gates, test_retry_limit_and_provider_retry_after | Reconcile first; limits and backoff honored; non-retryable stays blocked |
| Failure mapping | test_failure_mapping | Every kind has a recovery; dispatched side effect -> uncertain |
| Recovery | test_recovery_plan | SENT/UNKNOWN reconcile, FAILED blocked, unknown state blocked |
| Verified completion | test_outcome_classification, test_output_validation_binds_evidence | No success without verified, bound evidence |
| Approval binding | test_approval_must_match_action_and_be_fresh, test_unknown_action_is_critical | Changed params/target/expiry need new approval |
| Schemas | test_schema_contracts, test_retry_assessment_sample_matches_schema | All four schemas valid |

## 12. Known limitations / Prompt 6 needs

- No WORE implementation: WORE must persist retry state with CAS and call these gates.
- `app/ledger` is the existing action ledger; WORE wiring must reuse it, not add another.
- AISL tool idempotency keeps the reservation on timeout, but its status set
  (RESERVED, COMPLETED, FAILED) cannot express UNCERTAIN.
- Conflict records are not yet appended to the audit store.
- Output validator is not wired into a response composer.
- No provider-specific reconciliation adapters.
- `ports.py` defines `RetryStatePort`; nothing implements it yet.
- Disclosure and unknown-as-fact flags in output validation are still caller-supplied.
- Numeric values (freshness limits, 30 s settle, timeouts) need technical validation.
