# Problem 2, Prompt 7 — Architecture (Part 2)

Levels: **D** designed, **L** locally tested, **R** real-world validated. Nothing is R.
Classes: Existing, Proposed, Modified, New (newly required), Optional, Deferred.

## 1. System

```mermaid
flowchart LR
  U[User] --> API[FastAPI]
  API --> IARE
  SRE -->|accepted intent| IARE
  IARE --> AISL
  IARE --> UMCS
  IARE --> CIMS
  IARE --> SWIRE --> NEIA
  IARE -. not wired .-> WORE
  WORE -. design .-> AASF
  WORE -. design .-> UMCS
  WORE -. design .-> NEIA
  BBPS[BBPS deferred]
```

## 2. Data flow

```mermaid
flowchart TD
  I[User input: untrusted] --> A[AISL inspect]
  W[Web and messages: data only] --> A
  A --> P[IARE/CCTDE plan]
  M[(UMCS memory)] --> P
  P --> Z{AASF decision}
  Z -->|PERMIT| X[WORE step]
  Z -->|otherwise| Q[Ask, approve or reject]
  X --> E[Evidence] --> V[Verification] --> O[Checked output]
```

## 3. Sequence (design; the WORE runtime does not exist)

```mermaid
sequenceDiagram
  participant U as User
  participant I as IARE
  participant W as WORE
  participant A as AASF
  participant S as UMCS
  participant T as Tool or NEIA
  U->>I: command
  I->>I: inspect, plan, clarify
  I->>W: ExecutionRequirements
  W-->>I: run_id
  W->>A: authorize exact action
  A-->>W: decision and reference
  W->>S: checkpoint (compare-and-set)
  W->>T: dispatch once
  T-->>W: ack, result or timeout
  W->>S: checkpoint
  I->>I: verify outcome
  I-->>U: verified, unverified or conflict
```

## 4. CCTDE and the five agentic flows

Pipeline: inspect, retrieve owner-scoped context, resolve fields, ask when ambiguous, build a
subtask DAG, apply application-owned risk and approval, release as `ready_for_authorization`.
Lists below come from `app/aasf/flows.py`. Unknown combinations need approval.

| Flow | Automatic (examples) | Needs human approval |
|---|---|---|
| returns_refunds_claims | eligibility, status, return label, draft | refund acceptance or resolution, claim, replacement, fee waiver, exceptions |
| autonomous_cancellation | eligibility, options, draft, temporary hold | final or non-refundable cancellation, refund or credit acceptance |
| flight_hotel_train | search, policy, itinerary, status | final booking, payment, cancellation, change fee, alternate booking |
| grocery_recording_ordering | cart, item and budget checks, status | payment, final order, address change, substitution, high value |
| government_utility_complaints_bills | bill fetch, due date, drafts, search, status | complaint submission, bill payment, escalation, legal communication |

## 5. Verification and evidence hierarchy

Source ranks are per domain (`verification/authority.py`); source kinds are provider, payment,
merchant and biller APIs, authenticated portal, official web, confirmation message and user
evidence. Messages and user evidence alone never verify.

| Verification outcome | Evidence class (F7) | Meaning for the user |
|---|---|---|
| verified | VERIFIED | fresh authoritative record, no contradiction |
| unverified | PARTIALLY_VERIFIED | only messages or user evidence report it |
| unknown | UNVERIFIED | nothing reliable found |
| conflict | CONFLICT | sources disagree; show both |

The class `UNVERIFIED` therefore corresponds to outcome `unknown`, not `unverified`.

**Future confidence scoring (Deferred):** score only after labelled real outcomes exist. It
must never upgrade a class, authorize an action or use model self-confidence.

## 6. SWIRE with NEIA

```mermaid
flowchart LR
  Q[Query] --> S[SWIRE] --> N[NEIA fetch] --> A[AISL] --> X[Deterministic extract]
  X --> C[Attributed, unverified result] --> V[Verification]
```
No search provider exists, so this is not end to end. Retrieval is never proof.

## 7. CIMS gateway

```mermaid
flowchart LR
  R[NormalizedRequest] --> C[Capability filter] --> H[Admission and ProviderStatus]
  H -->|available| P[Provider adapter] --> G[GatewayResult]
  H -->|limited or down| F[Next eligible model or typed error]
```
CIMS owns credentials, routing, retry and model metadata. Gemini is test-only and its window
and quota values are unverified. UMCS receives a token budget.

## 8. Prompt-injection defence

Instruction levels: system security, application policy, user, authorized task, external data.
External data has no authority. AISL detects, IARE isolates, AASF still authorizes, output is
checked. Detection is not complete; authorization is the backstop.

## 9. Conflict resolution

`resolved`, `conflicting`, `insufficient`. Authority comes from the domain rule, never the
caller. A legal older state is history. Unresolved consequential conflicts stop the action.

## 10. Risk and approval boundaries

| Level or decision | Behaviour |
|---|---|
| LOW / MEDIUM, listed automatic | AASF may permit |
| HIGH / CRITICAL or listed approval action | human approval bound to the action fingerprint |
| REQUIRE_AUTHENTICATION, CLARIFICATION, USER_INTERVENTION | pause and ask |
| REJECT or AASF unavailable | fail closed |

Suggestion acceptance is not authorization. Payments are not executed in the MVP.

## 11. WORE execution state machine (New, L for pure logic)

```mermaid
stateDiagram-v2
  [*] --> requested
  requested --> authorized
  requested --> failed
  authorized --> dispatched
  authorized --> failed
  dispatched --> acknowledged
  dispatched --> externally_verified
  dispatched --> partially_completed
  dispatched --> failed
  dispatched --> unknown
  acknowledged --> externally_verified
  acknowledged --> partially_completed
  acknowledged --> failed
  acknowledged --> unknown
  partially_completed --> externally_verified
  partially_completed --> unknown
  unknown --> externally_verified
  unknown --> partially_completed
  unknown --> failed
```
Single owner `WORE`; compare-and-set on `version`; `authorized` records the AASF reference;
`externally_verified` needs an external reference. Caller must check that the evidence is
authoritative and that approval is still valid at dispatch. No durable store or runtime.

## 12. UMCS checkpointing

UMCS stores, WORE decides. Recovery rebuilds context only (`ContextRecoveryStatus`); it is a
different concept from the execution `recovery_status`. Designed write: owner, run_id,
step_id, state, expected version; a version mismatch rejects. Sensitive fields stay in the vault.

## 13. Errors and recovery

| Failure | Behaviour | Retry owner |
|---|---|---|
| Provider error or limit | typed error, bounded retry | CIMS |
| Lookup unavailable or stale | verification_unavailable | caller, user initiated |
| AASF or AISL unavailable | fail closed | none |
| Checkpoint write fails | do not dispatch | WORE |
| Timeout after dispatch | unknown, reconcile first | WORE |
| Hand-off reply lost | outcome unverified, no resubmit | IARE |
| Audit log fails after hand-off | state unchanged | none |

## 14. Component fields

The original Prompt 7 section 8 field list was not available in this pass. The fields below
are an assumption; send section 8 to align them.

| Component | Class | Level | Owns | Inputs to outputs | On failure | Security | Main gap |
|---|---|---|---|---|---|---|---|
| IARE | Modified | L (unit) | preparation, verification | command to PreparedTask | ask or mark unverified | AISL gate | no production composition |
| SRE | Existing | D | suggestions | signals to intent | handoff_failed | acceptance is not authority | not re-reviewed |
| CCTDE | Existing | D | planning | command to TaskSpecification | clarify | closed schema | no real sources |
| AISL | Modified (imports) | D | injection detection | content to outcome | fail closed | is a control | detection limits |
| AASF | Existing | D | authorization | request to decision | fail closed | fingerprint binding | real approval UX |
| WORE | New | L (logic) | execution state | StepState to StepState | reject | owner and CAS | no runtime or store |
| UMCS | Modified | D | memory, storage | query to bundle | degrade or block | owner scoping | idempotency table 0027 not applied |
| CIMS | Modified | L (status) | providers | request to result | typed error | keeps credentials | verified model data |
| SWIRE | Existing | D | retrieval | query to attributed result | unverified | data only | no search provider |
| NEIA | Modified (imports) | D | browser | action to result | human step | grants, redaction | real sites |
| Security (audit, redaction) | Modified | D | envelopes, detection | fields to envelope | reject | no raw values | no producers |
| Shared types and contracts | New | L | record shapes | records | ContractError | grants nothing | not wired |
| BBPS | Deferred | D | partner payments | request to outcome | fallback | approval and duplicate guard | no partner, no guard |

Confidence scoring is Deferred; a real STT provider and search provider are Proposed; a shared
provider-status store is New for multi-worker use; an admin diagram view is Optional.

## 15. BBPS fallback

No partner, inactive or under-scoped partner, or partner failure: `fetch_bill_or_fallback`
returns a permitted fallback. Amount and due date are never guessed; the user pays on the
merchant or biller page.
