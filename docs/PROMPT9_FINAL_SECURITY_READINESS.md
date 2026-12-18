# CALLISTO ECHO — Problem 4 — Prompt 9/9
# Final Security Testing, Debugging & Pilot Readiness

**Assessment date:** 2026-12-08  
**Review basis:** uploaded `callisto-echo(1).zip` plus the Prompt 8 hardened files already merged in the working tree.  
**Reviewer mode:** repository-level static review, executable local tests, targeted regression fix.  
**Decision:** **B — NOT READY FOR PILOT — MANDATORY SECURITY REQUIREMENTS REMAIN.**

> This is not a claim of absolute security. No external services, production Supabase project, production PostgreSQL, native browser runtime, WORE worker, AISL service, SREM service, CIMS provider adapter, KMS/HSM, or Razorpay sandbox credentials were available in this environment. Those integrations cannot honestly be reported as implemented or real-world validated.

## 1. Executive result

A repository review and targeted validation were completed. Two additional repository-level security gaps were fixed in code: (1) the gateway previously consumed a single-use approval before claiming the persisted execution intent; it now claims first, so a losing concurrent request cannot burn approval; and (2) authenticated Supabase users previously had direct INSERT/UPDATE RLS policies on AASF grants, approvals, standing approvals and ledger rows, which could bypass the API's AAL2 checks or forge ledger state. New migration `0009` requires a backend-only, transaction-local `app.aasf_internal_write` marker for these writes, and all corresponding backend stores now set it after user-context binding. A losing intent claimant does not consume approval; failed approval consumption after claim remains fail-closed and never calls the executor.

The deterministic AISL heuristic scanner was expanded for additional override, hidden HTML, credential exfiltration, approval-bypass and redirect indicators, including common zero-width Unicode obfuscation. Razorpay's future contract now validates raw-body HMAC format, bounded event structure, event IDs, state names and exact typed payment snapshots. It remains deliberately unwired: MVP payment execution stays disabled.

Latest local validation (Python 3.12.3, `aiosqlite` and `asyncpg` installed, SQLite test DB): **full backend suite 510 passed, 6 skipped, 0 failed** (`python -m pytest -q`). The 6 skipped tests are the live PostgreSQL RLS tests (`TEST_POSTGRES_URL` unset), so real-PostgreSQL RLS is **not validated**. Before the final fixes the same full suite showed 2 failures (P9-BUG-03 and P9-BUG-04 below); both are fixed and re-verified. Migration-head assertion expects `0009`. Node/Next.js frontend tests/build were not run because `node_modules` is absent.

## 2. Evidence classes

| Evidence class | Meaning in this report |
|---|---|
| Finalized design | A documented ownership or security decision from Prompts 1–8; not proof of runtime wiring |
| Implemented code | Code exists in the reviewed repository and is referenced below |
| Locally tested | The exact local test command completed successfully in this environment |
| Integration tested | Requires real connected services or a real PostgreSQL instance; not achieved unless explicitly stated |
| Real-world validated | Production-like external transactions/devices/users; not performed |
| Proposed/contract only | An interface, protocol, diagram, or deployment requirement exists but no concrete provider/runtime is present |

## 3. Architecture review findings

| Area | Repository evidence | Status | Pilot impact |
|---|---|---|---|
| Supabase authentication | `backend/app/auth/*`, protected API dependencies, JWT/JWKS verifier | Implemented; live Supabase integration not exercised | Needs staging integration test |
| PostgreSQL user data and RLS | user-owned ORM models, RLS migration helpers, PostgreSQL-specific tests | Implemented in migrations/code; live RLS not tested | Mandatory DB gate remains |
| Local Browser security | `security/local_browser_policy.py`, browser profile API and ownership tests | Server-side policy implemented; native OS storage/browser runtime absent | Mandatory device/runtime gate remains |
| Browser session encryption | Server deliberately stores metadata, not browser cookies | OS-protected client storage is contract/spec only | Cannot certify encryption at rest on device |
| Session Health Monitor | `services/session_health.py`, per-site adapter registry, expiry/unknown conditions | Deterministic evaluator implemented and unit-tested | Real-site adapter coverage and trusted observation source required |
| WORE checkpoint/recovery | AASF recovery contract and `RecoveryCheck` guards | Contract only; WORE runtime/checkpoint store absent | No end-to-end resume validation |
| AASF authorization engine | `aasf/pdp.py`, `integrations.py`, contracts, risk/flow policy | Implemented; worker bypass prevention needs deployment integration | All execution routes must be forced through gateway |
| Human approval | signed approval records, nonce, parameter fingerprint, DB provider | Implemented in backend; UI integrity/browser isolation not integrated | Approval UI/runtime validation required |
| Standing approval | scope matcher and persistence model/provider | Core matching exists; API/deployment lifecycle incomplete | Do not enable until full revoke/consumption tests in live DB |
| Approval UI integrity | own-UI target guard, signed server-side evidence, Prompt 9 migration 0009 write marker | Backend DB-write bypass path blocked in migration; real UI/browser trust boundary not tested | Apply migration 0009 and validate with Supabase role; native UI integration remains mandatory |
| Action Intent Ledger | DB model/store, state machine, reconcile; Prompt 9 migration 0009 blocks direct authenticated writes | Backend implementation hardened; live DB concurrency not tested | Apply migration 0009 and verify direct REST write denial, live unique-index and crash recovery |
| AISL | `security/data_protection.py` heuristic scanner and provider protocol | Signal contract + deterministic heuristics; no AISL service/pipeline | Cannot claim broad injection detection |
| Sensitive Vault | `umcs/sensitive_vault.py` adapter protocol and controls | Contract only; no KMS/object-store adapter | Sensitive data feature must remain disabled |
| 30-minute verification | `aasf/verification.py`, session-bound absolute expiry | Backend logic exists; revocation bug (P9-BUG-03) fixed; DB-backed tests pass on SQLite | Run on live PostgreSQL and production email-delivery integration |
| Payment safety | MVP blocks payment execution and requires user pay on merchant page; ledger records external action | MVP boundary implemented; provider flow not end-to-end tested | No CALLISTO-initiated payment pilot |
| Razorpay | `cims/razorpay_contract.py` pure webhook/state rules | Future contract only; no route, DB idempotency, or sandbox wiring | Production payments disabled |
| Side-effect classification | `aasf/risk.py`, `flows.py` | Implemented policy catalog; exhaustive external action catalog not proven | Unknown actions must remain denied/approval-required |
| High-value threshold | `data_protection.py` threshold policy and trusted quote contract | Configurable contract; no finalized production INR value | High-value policy cannot be enabled until owner supplies value/version |
| SREM notifications | Prompt 8 AASF request/outbox/security files | AASF-side contracts/outbox implemented; SREM absent | Delivery/feedback integration untested |
| Audit logging | `security/audit.py`, Prompt 8 audit model | Backend audit model/helpers exist; retention/append-only deployment controls require DB verification | Audit evidence gate remains |
| Admin security | Prompt 8 admin access model | Role/MFA policy helpers; real identity provider and privileged workflows absent | No privileged production admin access until integrated |
| Backup security | Prompt 8 backup security contract | Encryption/restore requirements documented; no deployed KMS/backup target | Backup restore gate remains |
| Privacy/data rights | Prompt 8 consent/export/deletion lifecycle contracts | Backend records/contracts; deletion propagation to all external stores not verified | No claim of complete DPDP compliance |

## 4. A1–A12 amendment integration matrix

| Amendment | Reviewed implementation | Result | Required before pilot |
|---|---|---|---|
| A1 Local Browser Session Security | Server-side profile ownership/lifecycle policy exists; native device secure storage is not in repo | PARTIAL | Implement/test OS keychain/DPAPI/Keychain-backed local storage, profile separation, wipe/revoke on supported devices |
| A2 Payment Safety | MVP blocks backend payment execution; external-action ledger and payment contract exist | PARTIAL | Verify user-pay handoff and transaction state; no automatic payment until provider integration is separately approved |
| A3 Human Approval & Standing Approval | Signed approvals, exact parameter fingerprint, single-use nonce, standing scope matcher | PARTIAL | Approval UI isolation, full standing approval lifecycle API and live concurrency/revocation tests |
| A4 Central Action Intent Ledger | SQL model/store and state transitions, reconciliation | IMPLEMENTED IN BACKEND | Live PostgreSQL unique-index, crash/restart and concurrent-worker validation |
| A5 Classification & Sensitive Vault | Classification rules and vault protocol | PARTIAL | Concrete UMCS/KMS/object store and access audit integration |
| A6 Absolute 30-Minute Verification | Backend challenge/verification code and session binding | IMPLEMENTED IN BACKEND; DB TESTS BLOCKED | Run database-backed tests; validate email provider and session revocation in staging |
| A7 Browser Session Expiry | Deterministic per-site monitor and recovery blockers | PARTIAL | Trusted native browser signal producer, maintained site adapters, WORE checkpoint integration |
| A8 Notification Integration | AASF producer/outbox contracts and D44/D49 Prompt 8 logic | PARTIAL | SREM integration, authenticated delivery feedback, cancellation/supersession end-to-end |
| A9 Side-Effect Classification | Risk and flow action catalog | IMPLEMENTED IN BACKEND | Validate every production tool/action against catalog; unknown stays fail-closed |
| A10 High-Value Threshold | Trusted quote + configurable threshold provider contract | PARTIAL | Business owner must supply finalized production INR threshold and policy version; no value inferred |
| A11 Admin & Privacy | Admin policy, consent/privacy lifecycle records | PARTIAL | Real MFA/IdP, admin UI/API, export/deletion propagation and access review process |
| A12 MVP/Pilot Readiness | This Prompt 9 review, tests and readiness decision | NOT READY | All mandatory controls below must pass in integration environment |

## 5. Security module responsibility matrix

| Component | Owns | Must not own | Repository status |
|---|---|---|---|
| Supabase Auth | Identity, token/session claims | AASF policy decisions | Implemented client/verifier; live tenant untested |
| AASF | Sole PDP, authorization, approval decisions, session-related security requests, audit evidence | Notification delivery, browser session storage, workflow state | Backend implemented; external wiring partial |
| AISL | Untrusted-content signals, threat and data classification | Authorization/approval | Contract + heuristic local scanner; AISL service absent |
| NEIA | Source provenance | Approval or execution | Provenance field contract only |
| WORE | Runs, steps, checkpoints, recovery, worker orchestration | PDP decisions | Not present in repository |
| Local Native Browser | Local profiles, device-protected session secrets, browser interaction | Authorization | Server contract/API only; native runtime absent |
| UMCS | Memory and Sensitive Vault persistence | Authorization | Sensitive Vault protocol only |
| SREM | Central notification delivery and preference/channel policy | Authorization decisions | Not present in repository |
| CIMS | External notification provider adapters; Razorpay only under separate payment architecture | AASF authorization | Razorpay pure contract only; provider adapter absent |
| BREM | Business workflow notification coordination | Duplicate approval/reauth notifications | Not present in repository |
| Action Intent Ledger | Durable intent, dedupe, state/reconciliation evidence | Workflow ownership or blind retries | Backend model/store implemented |
| Admin control plane | Privileged administration with separation of duties | Unrestricted user-data access | Policy helper only; full control plane absent |

## 6. Component architecture diagram

```mermaid
flowchart TB
  U[User] --> UI[Authenticated UI]
  UI --> API[FastAPI / Supabase Auth]
  API --> PDP[AASF — single PDP]
  AISL[AISL signals + NEIA provenance] --> PDP
  SESSION[Local Browser observations] --> SHM[Session Health Monitor]
  SHM --> PDP
  PDP <--> APPROVAL[Signed Human / Standing Approval]
  PDP <--> LEDGER[(Action Intent Ledger)]
  PDP -->|PERMIT only| WORE[WORE execution + checkpoints]
  WORE --> LNB[Local Native Browser]
  PDP -->|notification intent| OUTBOX[AASF producer outbox]
  OUTBOX --> SREM[SREM Notification Service]
  SREM --> CIMS[CIMS provider adapters]
  PDP --> AUDIT[(User-scoped audit store)]
  UMCS[UMCS Sensitive Vault] <-->|AASF permit required| PDP
```

WORE, native browser, AISL service, SREM, CIMS provider adapters and UMCS concrete vault are not present in the reviewed source. Their diagram nodes are target integrations, not implemented components.

## 7. Data-flow diagram

```mermaid
flowchart TD
  I[User instruction] --> G[Authenticated task grant]
  G --> W[WORE run/step context]
  W --> X[Trusted AISL + provenance + session observations]
  X --> P[AASF PDP]
  P -->|Reject / clarify / reauth / approval| H[Pause and ask user]
  P -->|Permit| L[Record intent before external side effect]
  L --> C[Atomic execution claim]
  C --> A[Consume exact approval if required]
  A --> E[External executor]
  E --> V[Verify external state]
  V -->|Confirmed/failed| L
  V -->|Unknown| Q[Pause; no blind retry]
  L --> AU[Append audit evidence]
```

## 8. Trust-boundary diagram

```mermaid
flowchart LR
  subgraph Untrusted[Untrusted content and agents]
    WEB[Web pages / DOM / email / files / API responses]
    LLM[LLM proposals]
  end
  subgraph TrustedSignals[Signal boundary]
    AISL[AISL inspection]
    NEIA[Provenance]
    BROWSER[Native browser allow-listed observations]
  end
  subgraph Policy[Trusted backend boundary]
    AUTH[Supabase verified identity]
    AASF[AASF PDP]
    APPROVAL[Server-signed approval store]
    LEDGER[Durable intent ledger]
  end
  WEB --> AISL
  WEB --> NEIA
  LLM -->|proposal only| AASF
  AISL --> AASF
  NEIA --> AISL
  BROWSER --> AASF
  AUTH --> AASF
  APPROVAL <--> AASF
  LEDGER <--> AASF
```

Untrusted text, webpage claims, LLM output, notification actions and browser UI events cannot grant permission. Only verified identity, persisted user grant, trusted signals and valid server-side approval evidence can contribute to a permit decision.

## 9. Local browser session lifecycle diagram

```mermaid
stateDiagram-v2
  [*] --> NEEDS_REAUTH
  NEEDS_REAUTH --> ACTIVE: user completes manual login / trusted bind
  ACTIVE --> NEEDS_REAUTH: expiry / revocation / binding change
  ACTIVE --> DISCONNECTED: user disconnects
  ACTIVE --> CLEARED: user clears profile
  DISCONNECTED --> NEEDS_REAUTH: explicit reconnect
  DISCONNECTED --> CLEARED: clear profile
  CLEARED --> NEEDS_REAUTH: fresh manual login required
```

The server lifecycle model is implemented. Local OS keychain storage, browser profile encryption and actual wipe operations are native-client responsibilities and are not present in this repository.

## 10. Session expiry detection sequence

```mermaid
sequenceDiagram
  participant B as Local Browser
  participant H as Session Health Monitor
  participant A as AASF
  participant W as WORE
  B->>H: allow-listed site observations
  H->>H: apply unique versioned site adapter
  H-->>A: ACTIVE / EXPIRED / UNKNOWN + reason
  A->>A: enforce fail-closed session gate
  alt EXPIRED or sensitive action with UNKNOWN
    A-->>W: pause + reauth required
    A->>A: stage audit + notification intent
  else ACTIVE
    A->>A: continue separate authorization checks
  end
```

## 11. Session recovery workflow

1. User re-authenticates manually in the correct local browser profile.
2. Trusted runtime confirms account and site identity.
3. WORE retrieves the durable checkpoint.
4. External state is rechecked before any continuation.
5. Prices, availability, deadlines and other time-sensitive facts are refreshed.
6. The Action Intent Ledger is reconciled; unresolved external outcomes block resume.
7. Changed parameters invalidate prior approval; fresh AASF authorization is required.
8. Only pending, not-yet-completed steps can resume.

`RecoveryCheck`, `recovery_blockers()` and `may_resume_recovered_task()` implement the AASF-side guard. WORE checkpoint retrieval and resume are not integrated in this repo.

## 12. AASF authorization workflow

```mermaid
flowchart TD
  R[Execution request] --> I{Verified user + owned resource?}
  I -->|No| D[Reject / authenticate]
  I -->|Yes| S{Persisted grant matches run, step, target, action?}
  S -->|No| D
  S -->|Yes| T{AISL threats or missing provenance?}
  T -->|Threat| D
  T -->|Missing provenance| U[Require user intervention]
  T -->|Clear| H{Session and data classification valid?}
  H -->|No| U
  H -->|Yes| A{Exact approval required and valid?}
  A -->|No| P[Require human approval]
  A -->|Yes| L[Record / claim intent]
  L --> E[Permit controlled execution]
```

## 13. Human approval workflow

- Approval is bound to owner, run, step, action, target, exact parameter fingerprint, nonce, issue time and expiry.
- Approval is signed server-side with HMAC-SHA256 and a key of at least 32 characters.
- Expired, consumed, superseded, revoked, wrong-owner, wrong-run/step, wrong-target, changed-parameter or invalid-signature records are rejected.
- Approval is consumed once only after the execution intent is claimed.
- The execution-race fix is in `backend/app/aasf/integrations.py`; regression tests are in `backend/tests/test_prompt9_execution_race.py`.

## 14. Standing approval workflow

Standing approval is restricted by immutable eligibility rules: only LOW/MEDIUM actions outside mandatory-human-approval actions; exact user, action, target, account; expiry; use count; optional amount/currency cap; explicit revocation. HIGH/CRITICAL and mandatory approval actions cannot be covered. The matching and consumption code exists, but production API lifecycle, approval UI and live database race tests remain integration gates. Do not enable standing approval in pilot until these gates pass.

## 15. Approval UI integrity design

- The browser agent cannot operate the trusted approval UI as an authority source.
- AASF rejects automation targeting the product's own configured UI host (`targets_own_ui`).
- Approval evidence comes from the authenticated server-side store and signed record, not DOM state or LLM claims.
- UI must render canonical action, target, exact amount/currency/beneficiary/parameters, expiry and risk before confirmation.
- UI must be isolated from agent-controlled browser context and use a fresh authenticated user interaction.
- The last two requirements are deployment/UI acceptance criteria; no production approval UI was found or validated in the provided project.

## 16. Action Intent Ledger architecture and state machine

```mermaid
stateDiagram-v2
  [*] --> INTENDED
  INTENDED --> SENT
  INTENDED --> FAILED
  SENT --> CONFIRMED
  SENT --> FAILED
  SENT --> UNKNOWN
  UNKNOWN --> CONFIRMED
  UNKNOWN --> FAILED
```

- Intent is persisted before the external side effect.
- Unique indexes and compare-and-set transitions protect duplicate/concurrent claims.
- `SENT` and `UNKNOWN` are reconciled by a trusted provider verifier; they are never blindly re-sent.
- `UNKNOWN` requires external-state resolution/user intervention.
- WORE run/step linkage is stored in the ledger model.
- Live PostgreSQL concurrency and restart recovery were not tested because no `TEST_POSTGRES_URL` was configured.

## 17. AISL-to-AASF security signal contract

`AISLSignals` maps to AASF `SecuritySignals`: prompt injection, malicious content, hidden instruction, credential theft, unauthorized tool execution, approval bypass, unauthorized data transfer, malicious redirect, unexpected download, threat categories, DLP findings, provenance, data classification, taint labels and policy version. AASF blocks threat-positive signals and requires provenance for untrusted content. The local `inspect_untrusted_content()` regex detector is heuristic and explicitly not complete protection. AISL service and multi-modal pipeline are not present.

## 18. Payment safety workflow

### MVP

- Payment actions (`payment_execution`, `bill_payment`, `change_fee_payment`, etc.) are blocked by the AASF execution gateway.
- The user completes payment directly on the merchant/provider page.
- Amount, beneficiary and reference must be checked by the user; AASF must not claim payment success without external verification.
- Payment-related irreversible actions remain approval-gated and ledger-tracked.

### Razorpay production architecture (contract only)

- Provider order/payment creation must be a server-side authenticated operation.
- Amount, currency, beneficiary and reference must match the approved fingerprint.
- Verify webhook HMAC over the raw body using `X-Razorpay-Signature`.
- Deduplicate using a database unique constraint on provider event ID; the current helper's in-memory `set` is test-only.
- Reconcile provider-fetched state; unknown status never authorizes retry.
- Store idempotent provider references and append audit evidence.
- No Razorpay route, persistent event store or sandbox transaction was available/tested. Do not enable production payment execution.

## 19. Sensitive data classification matrix

| Data kind | Current default classification | Handling boundary |
|---|---|---|
| Identity document | SECRET | UMCS vault only; AASF permit for retrieval |
| Financial record | CONFIDENTIAL | Owner-scoped; elevate if access-enabling secret present |
| Bank information | SECRET | Vault + fresh authentication + audit |
| Payment history | CONFIDENTIAL | Owner-scoped; redact unnecessary detail |
| Government record | CONFIDENTIAL | Owner-scoped; credentials elevate to SECRET |
| Contact information | INTERNAL | User-scoped; least disclosure |
| Health record | SECRET | Vault + fresh authentication + audit |
| Authentication record/browser session | SECRET | Never log or expose to LLM; device-protected storage only |
| Memory record | INTERNAL default | Inspect content and elevate by content |
| Uploaded document | INTERNAL default | AISL inspection before trust/use |
| Audit evidence | CONFIDENTIAL | Restricted access and retention |

Classification policy source: `backend/app/security/data_protection.py`. Unknown kinds require AISL classification; ambiguous legacy `SENSITIVE` requires semantic mapping rather than automatic promotion/demotion.

## 20. Sensitive Vault integration design

UMCS owns encrypted object storage and classification persistence. A concrete adapter must provide envelope encryption, KMS/HSM-managed keys, TLS 1.2+, per-object or tenant-scoped data keys, owner-scoped retrieval after AASF permit, append-only access/denial/deletion audit, retention expiry, verified deletion/key destruction, and exclusion from ordinary vector retrieval. Current `SensitiveVaultAdapter` is a protocol only; no actual KMS/object-store provider exists.

## 21. 30-minute verification workflow

- Challenge is user- and session-bound.
- OTP is single-use, expires, has bounded attempts/lockout and cannot be replayed.
- Verification window is absolute 30 minutes and is not extended by repeated reads.
- Logout/session revocation invalidates the window.
- SECRET record reads require active verification; high-risk actions still require separate AASF authorization/approval.
- Database-backed tests in `test_prompt7_security.py` now execute on SQLite and pass (after P9-BUG-03); they are not yet run on live PostgreSQL.

## 22. Side-effect classification matrix

| Class | Example | Policy |
|---|---|---|
| READ_ONLY | Public search, status lookup | May proceed with valid scope and session requirements |
| REVERSIBLE | Draft/cart preparation | Scope + session + policy; no final external effect |
| IRREVERSIBLE | Final cancellation/booking/submission | Human approval, exact parameter binding, ledger, external verification |
| FINANCIAL | Payment/order | Mandatory approval; MVP payment handoff only; threshold policy where configured |
| INVENTORY | Final grocery order/substitution | Approval and exact item/quantity/address validation |
| EXTERNAL | Message/complaint submission | Human approval where action catalog says; ledger and evidence |
| LEGAL | Official/legal communication | Mandatory human approval |
| PRIVACY | Sensitive record access | Classification, ownership, fresh verification as required |
| TIME_LIMITED | Deadline/availability action | Revalidate current facts immediately before execution |
| COST | Fee-generating action | Explicit cost disclosure and approval |

Unknown actions and unknown flow/action combinations fail closed or require human approval.

## 23. Configurable high-value threshold design

- Threshold is provided by a trusted, versioned policy provider, scoped by currency/action category and optionally user.
- Total payable is computed in integer minor units from subtotal + tax + delivery + service − discount.
- Quote reference and amount are bound into the policy parameters and approval fingerprint.
- Missing policy, missing quote or malformed quote requires human approval/intervention.
- The production INR threshold is deliberately **not supplied or inferred**. Policy remains disabled/approval-required until the product owner provides threshold, currency, effective date and policy version.

## 24. Notification integration and security design

AASF is the sole source of confirmed approval/re-authentication notification intents. AASF owns request authorization, intent/outbox, stable identity, idempotency, cancellation/supersession and audit. SREM owns delivery, channel choice, preferences, quiet hours, retries and delivery state. CIMS owns external provider adapters. Notification click only opens the authenticated app; it cannot approve or execute. D44 suppression and D49 exactly-five P0 registry are covered by Prompt 8 code/contracts and tests. Delivery state is informational only. SREM/BREM/WORE runtime integration is absent, so no real delivery/duplicate suppression end-to-end claim is made.

## 25. Database schema and RLS documentation

Reviewed model groups include user-owned profile/task/chat/memory/payment/booking/account/document records; AASF authorization grants and approvals; action intents/ledger; browser profiles; security verification; Prompt 8 notification/outbox/audit/admin/privacy records. User ownership is represented by `user_id`; database access uses scoped sessions and RLS migration policies. The repository includes PostgreSQL RLS tests, but none were run against a live PostgreSQL instance. Service-role use must remain backend-only; frontend source tests check for service-role leakage. Do not infer production RLS correctness from SQLite tests.

## 26. Versioned API and event contracts

| Contract | Owner | Caller | Inputs/outputs | Failure/security boundary | Version status |
|---|---|---|---|---|---|
| Supabase identity | Auth service | API dependencies | JWT -> verified user/session | Invalid/revoked token rejected | Existing `/api/v1` |
| Authorization grant | AASF | Authenticated UI/backend | run/step/target/action scope -> persisted grant | AAL2/API owner check; never trust client user ID | `/api/v1/aasf` |
| Authorization decision | AASF | WORE adapter/UI | action context -> decision/risk | PDP sole authority; fail closed | `/api/v1/aasf` |
| Approval request/decision | AASF | Authenticated UI | exact action parameters -> signed single-use evidence | nonce, expiry, owner, signature, fingerprint | Backend contract |
| Standing approval | AASF | Authenticated UI | exact bounded scope -> standing record | LOW/MEDIUM only; revocation/use limits | Partial lifecycle |
| Action Intent Ledger | AASF ledger | WORE gateway | intent/claim/outcome -> durable state | unique claim, CAS, no blind retry | DB-backed |
| Session health | Local Browser/AASF boundary | AASF | allow-listed observations -> ACTIVE/EXPIRED/UNKNOWN | no secrets/page content; LLM not authority | Contract + evaluator |
| AISL security signal | AISL | AASF | threat/provenance/classification -> signals | signal never grants permission | Contract |
| Sensitive Vault | UMCS | AASF-approved service | owner/object/classification/permit -> bytes | KMS + owner scope + audit | Protocol only |
| Notification request | AASF | SREM | safe title/message/action ref/idempotency -> accepted/refused | no secrets; click cannot authorize | Prompt 8 contract |
| Notification feedback | SREM | AASF | event ID + allowed delivery state -> audit event | informational only | Prompt 8 contract |
| Razorpay webhook | CIMS | Razorpay | raw body/signature/event ID -> verified state | HMAC, DB dedupe, reconciliation | Pure helper only |
| Audit event | AASF/security | Backend services | actor/action/resource/outcome/details -> append evidence | redaction, owner scope, restricted reads | Backend model/helper |
| Privacy lifecycle | Platform/UMCS | Authenticated user/admin | consent/export/delete requests -> status/evidence | user rights, least privilege, propagation | Partial contract |

No undocumented endpoint or new status vocabulary is declared here. Any contract requiring an absent external owner remains a deployment integration gate.

## 27. Error-handling matrix

| Failure | Required behavior | Current implementation/evidence | Remaining integration check |
|---|---|---|---|
| Database unavailable | Fail closed; safe 503; do not execute | DB health/session error handling tests | Async driver/live DB tests |
| API timeout | Treat side-effect outcome as uncertain; reuse same logical intent only after reconciliation | Ledger UNKNOWN/reconcile | Provider integration |
| Network interruption | Session UNKNOWN; pause sensitive actions | Session Health Monitor | Native browser signals |
| Website outage/maintenance | UNKNOWN, not EXPIRED; pause | Session evaluator tests | Real site adapter tests |
| Session expiry | Pause; reauth; no automatic password re-login | Session enforcement contract | Native runtime/WORE |
| Invalid authentication | Reject | Supabase verifier/API tests | Live Supabase |
| Approval expiry/parameter change | Reject and request fresh approval | signed approval checks | Live DB/UI |
| Payment timeout/unknown | Reconcile; never blind retry | ledger and Razorpay pure rules | Razorpay sandbox/provider API |
| Duplicate action | Unique intent/claim; do not re-send | ledger tests | PostgreSQL concurrency |
| Notification delivery failure | Audit only; never bypass AASF | Prompt 8 tests/contracts | SREM feedback integration |
| Application restart | Reconcile SENT/UNKNOWN before resume | Ledger reconciliation contract | WORE checkpoint runtime |
| User cancellation | Stop future work; external action separately verified | contract and ledger boundaries | WORE integration |
| Partial execution | Mark uncertain; verify external state before continuation | ledger state machine | Five flow end-to-end tests |

## 28. Five MVP flow readiness

| MVP flow | Repository policy representation | End-to-end status | Mandatory controls before pilot |
|---|---|---|---|
| Returns, Refunds & Claims | `FLOW_AUTOMATIC_ACTIONS` and `FLOW_APPROVAL_ACTIONS` | NOT E2E TESTED | WORE, merchant/site adapters, claims submission, external verification, notification and recovery |
| Autonomous Cancellation | Policy action catalog and approval boundaries | NOT E2E TESTED | Cancellation state verification, refund/credit exact approval, duplicate protection |
| Flight / Hotel / Train | Search vs final booking/cancellation split | NOT E2E TESTED | Live availability/price revalidation, approval UI, provider booking verification |
| Grocery Recording & Ordering | Cart build vs final order/payment/address/substitution approvals | NOT E2E TESTED | Merchant adapter, quote threshold policy, item/address verification, no duplicate orders |
| Government Utility Complaints & Bills | Bill fetch/reminder vs bill payment/complaint/escalation split | NOT E2E TESTED | Official endpoints, beneficiary/amount verification, legal submission approval, receipt verification |

All five flows are represented in policy code, but the repository does not contain the WORE worker or external connectors required to exercise them end-to-end. They must not be described as pilot-tested.

## 29. Test and validation report

### 29.1 Executed commands

| Test ID / command | Objective | Preconditions/environment | Expected | Actual | Result | Evidence |
|---|---|---|---|---|---|---|
| P9-RACE-01 `pytest tests/test_prompt9_execution_race.py::test_losing_concurrent_claim_does_not_consume_approval` | Duplicate loser does not burn approval | Local Python 3.13; fake providers | No consume; no external call | Pass | PASS | `backend/tests/test_prompt9_execution_race.py` |
| P9-RACE-02 `pytest tests/test_prompt9_execution_race.py::test_revoked_approval_after_claim_fails_closed_before_external_send` | Revoked/used approval fails after claim | Local Python 3.13; fake providers | Mark intent uncertain, no external call | Pass | PASS | same file |
| P9-REG-01 `pytest tests/test_aasf_integrations.py tests/test_action_ledger.py` | AASF gateway, approval boundary, ledger dedupe/reconcile/payment contract | Local in-memory fakes | Existing regression behavior preserved | Included in passing selection | PASS | test files named in command |
| P9-REG-02 `pytest tests/test_prompt8_notifications.py tests/test_prompt8_admin_privacy_backup.py` | Prompt 8 notification/admin/privacy regression | Local unit tests | No regression | Included in passing selection | PASS | test files named in command |
| P9-SUITE-01 `python -m pytest -q` (backend dir) | Full backend suite incl. DB-backed, 30-min verification, isolation, browser-profile API | Termux (Android arm64), Python 3.13; aiosqlite + asyncpg installed; SQLite test DB; no live PostgreSQL | All tests pass | 510 passed, 6 skipped (live PostgreSQL RLS), 0 failed | PASS (SQLite only) | Pytest terminal output |
| P9-VER-01 `tests/test_prompt7_security.py::test_session_revocation_invalidates_verification_window` | Session revocation ends 30-min verification window | SQLite test DB | Revoked verification inactive | Failed before fix (CHECK violation); passes after P9-BUG-03 fix | PASS (after fix) | Pytest output |
| P9-LOG-01 `tests/test_db_session.py::test_production_does_not_log_sql` | Production logs DB error class only, no SQL | Python 3.12.3 | Class-name log, no SQL | Failed before fix (test log capture stripped); passes after P9-BUG-04 fix | PASS (after fix) | Pytest output |
| P9-COMPILE-01 `python -m compileall -q app tests migrations` | Python syntax/bytecode compilation | Local Python 3.13 | No syntax errors | Completed without error | PASS | Command result |
| P9-MIG-01 Alembic PostgreSQL offline SQL generation to `head` | Validate migration chain and emitted PostgreSQL SQL | Dummy offline PostgreSQL URL; no DB connection | Revision 0009 SQL generated | 63,332 characters; marker policies present | PASS (offline generation only) | Command result |
| P9-DB-01 `tests/test_rls_postgres.py` | Live RLS and cross-user isolation | Termux, Python 3.13; throw-away local PostgreSQL 18.2; `TEST_POSTGRES_URL` set | DB isolation tests pass | 6 passed (earlier run without the variable: 6 skipped) | PASS (local PostgreSQL only; not Supabase) | Pytest terminal output |
| P9-SUITE-02 `TEST_POSTGRES_URL=... python -m pytest -q` (backend dir) | Full backend suite with live PostgreSQL RLS tests enabled | Termux, Python 3.13; local PostgreSQL 18.2; aiosqlite + asyncpg installed | All tests pass | 516 passed, 0 skipped, 2 warnings | PASS (local PostgreSQL; not Supabase) | Pytest terminal output |
| P9-MYPY-01 `mypy app` | Static type check | Termux; mypy 1.20.2 (mypy 2.4.1 crashes: `ast_serialize` fails to load on Android) | No type errors | 63 errors in 13 files; typing-only (missing annotations, SQLAlchemy/FastAPI/Starlette stub noise, narrowing losses); no functional errors confirmed | PENDING (not clean) | mypy output |
| P9-FE-01 frontend `npm test`, `npm run typecheck`, `npm run lint`, `npm run build` | Frontend regression/build | Requires Node dependencies | Commands pass | Not run; `node_modules` absent | NOT RUN | Environment inspection |
| P9-PAY-01 Razorpay sandbox | Payment/webhook/reconciliation | Sandbox credentials/provider access | Sandbox-only tests pass | Not run; no credentials/provider integration | NOT RUN | No sandbox access |
| P9-EXT-01 SREM/CIMS/WORE/AISL/native browser/UMCS | Integration and five-flow E2E | External systems/runtimes | Connected integration passes | Not available in supplied project/environment | NOT RUN | Static repository inventory |

Full backend command (no files ignored):

```bash
cd backend
python -m pytest -q
```

Latest actual result: **510 passed, 6 skipped**. The skips are live PostgreSQL tests only; this is a SQLite result, not a PostgreSQL or production validation.

**Evidence note (8 December 2026):** The 510 passed / 6 skipped result comes from a local Termux run (Android arm64, Python 3.13), run in `backend/` with `pytest -q`. The 6 skips are `tests/test_rls_postgres.py` (`TEST_POSTGRES_URL` not set). No code was changed. Release decision remains **B — NOT READY FOR PILOT**.

**Evidence note 2 (8 December 2026):** A second local Termux run (Python 3.13) against a throw-away local PostgreSQL 18.2 gave `tests/test_rls_postgres.py` 6 passed and the full backend suite 516 passed, 0 skipped, 2 warnings. This is local PostgreSQL only, not Supabase. Release decision remains **B — NOT READY FOR PILOT**.

**Evidence note 3 (8 December 2026):** Migration `0009` was applied to a staging Supabase project (`alembic current` = `0009 (head)`); RLS is on for all `public` tables; in the SQL Editor an `authenticated` INSERT into `aasf_authorization_grants` without the `app.aasf_internal_write` marker was denied (42501), and with the marker it passed RLS. SQL-level evidence only.

**Evidence note 4 (8 December 2026):** On staging Supabase with a real user JWT, `POST /rest/v1/aasf_authorization_grants` was denied (HTTP 403, PostgREST error 42501) and the own-row `GET` returned 200 with an empty list. Only that one table was tested over REST.

**Evidence note 5 (8 December 2026):** The same REST check on staging Supabase was repeated for `aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger` and `aasf_human_approvals`: every direct POST was denied (HTTP 403, 42501). REST write-denial is now verified on all six tables changed by migration `0009`.

**Evidence note 6 (8 December 2026):** A one-off concurrency script (not part of the repository) was run in Termux against the throw-away local PostgreSQL 18.2 (`rls_test`, migrations to `0009`, sessions running as the `authenticated` role under RLS, 10 parallel sessions per case): (1) the same action recorded concurrently produced 1 ledger row and 9 `DuplicateAction`; (2) the same `INTENDED` to `SENT` transition had exactly 1 winner and 9 stale refusals; (3) `claim_execution` on one authorized intent succeeded exactly once. All three passed. Not covered: concurrent approval consumption, standing-approval `max_uses` under concurrency, crash/restart recovery and provider-timeout cases.

**Evidence note 7 (8 December 2026):** A second one-off script (not part of the repository) ran in Termux against the throw-away local PostgreSQL 18.2 (`rls_test`, migrations to `0009`, sessions as `authenticated` under RLS, 10 parallel sessions): (A) concurrent consumption of one single-use approval had exactly 1 winner, final status `CONSUMED`, no reuse afterwards; (B) a standing approval with `max_uses=3` was consumed exactly 3 times with `used_count=3`; (C) two real child processes were killed with `os._exit(137)`, one right after `INTENDED` and one right after `SENT`; after restart the `SENT` row was verified once and moved to `CONFIRMED` without resending, the `INTENDED` row blocked a blind retry, and a `CONFIRMED` action could not be recorded again; (D) a provider timeout moved a `SENT` row to `UNKNOWN` (twice), a retry was blocked, and a later successful verification moved it to `CONFIRMED`. All 8 checks passed. Scope: ledger and approval store only, not the full gateway or any real provider; standing-approval account/amount/currency/expiry/revocation under concurrency were not tested.

**Evidence note 8 (8 December 2026):** (a) Migration downgrade/upgrade on the throw-away local PostgreSQL 18.2 (`rls_test`, with `DATABASE_URL` explicitly overridden after confirming the override reached the local server): the first `alembic downgrade base` FAILED because migration `0007` dropped function `deny_security_audit_events_mutation()` before the dependent trigger `security_audit_events_append_only` (the transaction rolled back; database stayed at `0009`). Fixed by adding a `DROP TRIGGER IF EXISTS security_audit_events_append_only ON security_audit_events` line before the function drop in the `0007` `downgrade()` only (upgrade path and the staging database are unaffected). After the fix, `downgrade base` to the baseline and `upgrade head` back to `0009 (head)` both succeeded. (b) On staging Supabase the notification type registry contains exactly five rows, all `enabled` with `maximum_priority = P0`: `ACCOUNT_SECURITY_CHANGE`, `APPROVAL_REQUIRED`, `REAUTH_REQUIRED`, `SECURITY_CRITICAL`, `STANDING_APPROVAL_REQUIRED`. Source: local Termux run and Supabase SQL Editor.

Still pending (not ticked): `mypy app` (63 typing-only errors seen with mypy 1.20.2, no functional errors confirmed); `ruff check .` (only style findings E501/I001/UP017/B023/F811 seen so far, no functional errors confirmed); frontend `npm test`/typecheck/lint/build; external integrations and the five E2E flows.

### 29.2 Test coverage by risk area

| Test group | Objective / preconditions | Expected behavior | Actual result |
|---|---|---|---|
| Auth/JWKS/config | Invalid/expired tokens and configuration | Reject unsafe auth | Included in filtered passing suite |
| User isolation API/model | Cross-user access denied; SQLite async driver | No cross-user access | Pass on SQLite; not validated on live PostgreSQL |
| PostgreSQL RLS | Real DB roles/policies; needs `TEST_POSTGRES_URL` | No unauthorized access | 6 passed on local PostgreSQL 18.2; Supabase/migration 0009 staging not validated |
| Browser profile API | Ownership, manual login, lifecycle, secret redaction; SQLite | Owner-only and secret-free | Pass on SQLite |
| Session monitor | Expiry/OTP/CAPTCHA/network/outage/host mismatch | UNKNOWN vs EXPIRED correctly separated | Included in filtered passing suite |
| AASF PDP/integrations | Scope, identity, AISL, approvals, session, payment block | Fail-closed and no unauthorized executor | Included in filtered passing suite |
| Action Intent Ledger | Duplicate, illegal transition, timeout/unknown reconciliation | No blind retry | Included in filtered passing suite |
| Prompt injection | Heuristic detection + PDP blocking | Signals block; no claim of total detection | Included in filtered passing suite where test module selected |
| 30-minute verification | Session-bound single-use absolute expiry | Reject replay/expiry/revocation | Pass on SQLite after P9-BUG-03 fix; live PostgreSQL not run |
| Prompt 8 notifications/admin/privacy | D44/D49 and security model regressions | Informational delivery; no authorization by feedback | Included in filtered passing suite |
| Razorpay | HMAC/event-envelope/state/idempotency/payment-snapshot pure helpers | Reject invalid signature, malformed event, duplicate ID and typed amount/beneficiary mismatch | Included in filtered passing suite; no route/database/sandbox |
| Five agentic flows | Real WORE + providers + checkpoint + external state | Full E2E pass for each flow | Not run; runtime/connectors absent |

## 30. Bugs found and fixes

### P9-BUG-01 — Single-use approval could be consumed by a request that lost the intent claim

- **Cause:** `AASFExecutionGateway.execute()` called `approvals.consume()` before `ledger.claim_execution()`.
- **Impact:** In a concurrent duplicate/race, a losing request could consume the approval even though it never acquired the execution claim. The user would need to create a new approval; audit semantics would also be confusing.
- **Affected file:** `backend/app/aasf/integrations.py`.
- **Fix:** Claim the durable intent first. Only the winner consumes approval. If consume fails after claim, mark the intent `UNKNOWN_OUTCOME` (fail-closed), mark the unsent action record failed, and do not invoke executor.
- **Regression tests:** `backend/tests/test_prompt9_execution_race.py` — two tests.
- **Validation:** Both tests passed in the focused and filtered test runs.

### P9-BUG-02 — Authenticated REST role could directly forge AASF authorization and ledger evidence

- **Cause:** Migrations `0003`–`0005` allowed authenticated users to insert/update their own authorization grants, approval rows, standing approvals and action ledger rows. RLS owner checks did not enforce the API's AAL2/origin checks and allowed a client to write ledger states directly.
- **Fix:** Added migration `20261208_0009_aasf_write_boundary.py`. It replaces INSERT/UPDATE policies with checks requiring both `auth.uid()` ownership and transaction-local `app.aasf_internal_write='on'`. Authorization grants are immutable after issue. The legacy human-approval table is also protected. Backend grant, approval, standing-approval, intent-ledger and shared action-ledger stores set the marker through `attach_aasf_write_context`; the marker is not accepted from request fields or headers and clears on commit/rollback.
- **Required deployment step:** Apply migration `0009`, then verify direct Supabase REST INSERT/UPDATE attempts fail for all protected tables while backend API flows continue to work. PostgreSQL offline SQL generation through `head` succeeded (63,332 characters); this does not replace a live migration or RLS test.

### P9-HARDEN-03 — AISL and Razorpay pure contracts were too narrow

- **Fix:** Expanded deterministic AISL heuristics with Unicode compatibility normalization, zero-width removal and additional attack indicators. Hardened Razorpay helper validation for signature format, event envelope size/shape, event IDs, unknown states and exact typed payment snapshots. No webhook/payment route was enabled.
- **Regression tests:** `backend/tests/test_prompt9_security_contracts.py` — injection corpus, classification/threshold, amount arithmetic and Razorpay contract tests.

### P9-BUG-03 — Session revocation crashed and left verification window unrevoked

- **Cause:** `revoke_session_verification()` and `revoke_user_verifications()` set `expires_at=now` together with `status='REVOKED'`. When `now` is not later than `verified_at`, this violates `ck_sensitive_verifications_expiry_after_verified` (`expires_at > verified_at`), so the update raised an `IntegrityError` and the revocation (logout/session revocation) failed.
- **Impact:** Logout or session revocation during an active 30-minute sensitive verification could fail, leaving the verification ACTIVE. Security-relevant (Prompt 9 §10).
- **Affected file:** `backend/app/aasf/verification.py`.
- **Fix:** Revocation now only sets `status='REVOKED'`; `active_verification()` already requires `status='ACTIVE'`, so a revoked row can never be used. The absolute `expires_at` is left intact and the CHECK constraint is respected.
- **Validation:** `test_session_revocation_invalidates_verification_window` failed before and passes after; full suite 510 passed.

### P9-BUG-04 — Production SQL-log-safety test could not capture logs

- **Cause:** `captured_logs` in `backend/tests/conftest.py` attached its handler to child loggers before `create_app()`. On Python 3.12, `logging.config.dictConfig` clears handlers on child loggers of configured loggers, so the handler was removed and the test saw an empty log list.
- **Impact:** Test-harness defect only (no product code change); the safe-logging behavior (error class only, no SQL) was not being verified.
- **Affected file:** `backend/tests/conftest.py`.
- **Fix:** The fixture re-attaches its handler after every `dictConfig` call and restores the original function on teardown.
- **Validation:** `test_production_does_not_log_sql` failed before and passes after; other log-based tests still pass.

No unnecessary rewrites or duplicate modules were introduced.

## 31. MVP security readiness checklist

Mandatory pilot baseline remains incomplete because integration and live validation gates are absent:

- [x] Supabase Auth code and verified user dependency exist.
- [ ] Live Supabase staging auth/session/revocation tests.
- [x] PostgreSQL RLS policies/migrations exist.
- [x] Live PostgreSQL RLS/cross-user tests. **[18 Dec 2026, Termux PostgreSQL 18: `test_rls_postgres.py` and two-user probes on local PostgreSQL passed; not a full Supabase run]**
- [x] Secret redaction and forbidden-field guards exist.
- [ ] Native OS-protected browser session storage verified on supported OSes.
- [ ] Local browser profile isolation/restart/logout/wipe tested on actual client.
- [x] No automatic password-based third-party re-login in server contract.
- [x] Per-site session adapter/evaluator exists.
- [ ] Trusted browser observation source and real site adapters validated.
- [x] Session Health Monitor and recovery guard exist.
- [ ] WORE checkpoint/recovery runtime integration tested.
- [x] AASF PDP and execution gateway exist.
- [x] Signed exact-parameter approval logic exists.
- [ ] Production approval UI integrity verified.
- [x] Standing approval scope guard exists.
- [ ] Standing approval production lifecycle and concurrency validated.
- [x] Action Intent Ledger model/store/state machine exist.
- [ ] Live PostgreSQL unique claim/restart recovery validated.
- [x] AISL signal contract and local heuristic scanner exist.
- [ ] AISL service and multi-source injection pipeline integrated.
- [x] MVP payment execution is blocked; user-pay boundary documented.
- [ ] Payment handoff and reconciliation tested with real provider sandbox.
- [x] High-value quote/policy contract is fail-closed.
- [ ] Final production INR threshold supplied and versioned by owner.
- [x] Side-effect and flow action classification exists.
- [x] Sensitive data classification vocabulary exists.
- [x] Backend 30-minute verification logic exists.
- [ ] Database-backed verification tests and email delivery staging test.
- [x] AASF notification intent/security integration contracts exist.
- [ ] SREM delivery and CIMS provider integration tests.
- [x] User-specific audit model/helpers exist.
- [ ] Production append-only/retention/access review and RLS validation.
- [x] Admin least-privilege/MFA policy helpers exist.
- [ ] Real admin IdP/MFA and audited emergency-access workflow.
- [x] Backup encryption/restore requirements documented.
- [ ] KMS/HSM-backed backup and restore drill.
- [ ] Automated full backend test suite green with all drivers.
- [ ] E2E tests for all five flows.
- [ ] Monitoring, alerting, incident response and failure recovery operational.

## 32. Post-pilot hardening roadmap

1. Connect WORE and require every executor to use `AASFExecutionGateway`; remove/disable bypass paths.
2. Integrate native browser runtime with OS-protected storage and device/profile lifecycle tests.
3. Deploy AISL/NEIA signal pipeline; test visible/hidden DOM, attributes, files, email and API response sources.
4. Deploy SREM/CIMS and run idempotent delivery/cancellation/supersession integration tests.
5. Deploy UMCS Sensitive Vault with KMS/HSM and test deletion/key destruction.
6. Complete admin MFA, separation of duties, emergency access and periodic review.
7. Complete backup encryption, integrity verification and restore drill.
8. Run the backend suite on real PostgreSQL (`TEST_POSTGRES_URL`) and the frontend suite with Node dependencies (SQLite backend run already passes: 510 passed, 6 skipped).
9. Run all five flow E2E suites with provider sandboxes and restart/timeout fault injection.
10. Obtain final production INR threshold and policy version; until then keep threshold-controlled orders requiring human approval.
11. Complete DPDP Act legal review and operational data-rights/deletion mapping; do not claim legal compliance from code review alone.
12. Complete threat model, penetration test, monitoring/alerting and incident response exercise before limited pilot.

## 33. Final security decision

<badge> B — NOT READY FOR PILOT — MANDATORY SECURITY REQUIREMENTS REMAIN </badge>

Reasons:

1. WORE and all five external workflow integrations are not present, so there is no end-to-end evidence for the five MVP flows.
2. Native browser runtime and OS-protected storage are not available for device-level validation.
3. AISL service, SREM, CIMS provider adapters and UMCS concrete vault are absent; only contracts/helpers exist.
4. Live PostgreSQL RLS, concurrency and database-backed verification tests were not run.
5. Production approval UI, admin MFA/IdP, KMS backup and restore validation are not integrated.
6. Razorpay sandbox tests were not possible; payment execution remains disabled by the MVP boundary.
7. Production INR high-value threshold is intentionally unspecified; do not enable threshold policy until supplied by the owner.
8. Backend suite passes on SQLite (510 passed, 6 skipped); live PostgreSQL RLS tests and frontend tests/build were not run.

**Pilot restriction:** Do not grant pilot access to agentic side-effect flows. Keep booking, cancellation, order placement, bill payment, claims/complaint submission, sensitive vault access, standing approvals, and any threshold-controlled high-value execution disabled until the mandatory integration and validation gates pass. Read-only/manual-assisted functionality may be evaluated separately only after the product owner approves a reduced-scope threat model.

**Final principle:** Security Baseline → Correct Authorization → Human Approval → Safe Execution → External State Verification → Auditability → Controlled Recovery.
