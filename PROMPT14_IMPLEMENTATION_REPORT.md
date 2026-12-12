# CALLISTO ECHO — AISL Prompt 14/14
# Final Integration, Security Audit & Validation Report

**Audit basis:** Prompt 1–13 source tree in this workspace, including the Prompt 13 delta ZIP.  
**Audit date:** 10 December 2026.  
**Scope:** static source inspection, targeted regression tests, migration graph inspection, offline PostgreSQL SQL generation, import/compile checks, and local microbenchmarks.  
**Not performed:** live production deployment, live Supabase/PostgreSQL migration, real external NEIA/IARE/WORE/TOME/SREM/BREM/DREM/SRE services, live CIMS provider feed, real ClamAV daemon, external vector database, or production credentials.

## 1. Executive decision

<details>
<summary>Final security recommendation</summary>

**B. NOT READY FOR PILOT — MANDATORY SECURITY REQUIREMENTS REMAIN.**

The repository contains all 18 logical AISL components and the targeted local regressions now pass. However, the S1–S10 contract probe harness reports 42 `NOT_RUN` cases because the corresponding cross-architecture conformance adapters are not all present. The NEIA capture service, several named architecture interfaces, live CIMS feeds, real UMCS/Vault, external AV/reputation services, and PostgreSQL-backed runtime verification still need controlled integration evidence. Do not enable pilot traffic based on this code audit alone.

</details>

The recommendation is not a claim that AISL is insecure or that every component is unfinished. It means that code-level coverage is materially present, but mandatory deployment-boundary evidence is incomplete. No absolute-security or legal-compliance claim is made.

## 2. Confirmed fixes made in Prompt 14

| Issue found | Affected files | Security/operational impact | Fix |
|---|---|---|---|
| Two migration files declared revision `0010` and both created `aisl_jailbreak_signatures` with incompatible schemas. | `migrations/versions/20261209_0010_aisl_jailbreak.py`, `20261209_0010_aisl_prompt3.py` | Alembic had multiple heads/overlapping revisions; applying history could fail or create conflicting schema. | Retained the Prompt 3 migration matching the active persistence model; removed the unused duplicate migration and recorded exact deletion in `DELETE-FILES-PROMPT14.txt`. The remaining chain is one head, `0016`. |
| Two ORM modules declared the same `aisl_jailbreak_signatures` table. | `app/db/models/aisl_jailbreak.py`, `app/db/models/aisl.py`, `app/db/models/__init__.py` | Importing the Prompt 3 persistence adapter after the model registry could raise SQLAlchemy `InvalidRequestError`. | Registered the active `aisl` ORM module and removed the conflicting unused model. Persistence import now succeeds. |
| Prompt 3 policy file `policies/jailbreak_v1.toml` was absent although the engine required it. | `app/aisl/policies/jailbreak_v1.toml` | Jailbreak engine construction/assessment could fail with missing file/key errors and ingress would return `UNKNOWN`. | Restored a bounded, versioned policy file with severity points, weights, thresholds, limits, semantic and multi-turn settings. |
| Public jailbreak package exports mixed legacy compatibility helpers with engine classes; imports expected by Prompt 3 callers were missing or resolved to modules/classes with incompatible constructors. | `app/aisl/jailbreak/__init__.py`, `app/aisl/service.py`, `app/aisl/ingress.py` | Prompt 3 API consumers and package imports failed; service wiring could bind the wrong detector type. | Kept compatibility names stable and exposed the engine adapter explicitly as `JailbreakEngineDetector`; updated service wiring. |
| Chat gate did not accept or run the sensitive-data detector/canary monitor before model assessment. | `app/aisl/jailbreak/engine.py`, `app/aisl/service.py` | Sensitive input could reach jailbreak/model assessment before deterministic DLP. | Added pre-model sensitive-data/canary inspection; secret, canary, or unknown scan state returns a hold/quarantine signal before model handoff. |
| General orchestration treated every medium-severity finding like a high-severity block. | `app/aisl/orchestrator.py` | Benign confidential content such as contact email could be quarantined instead of restricted. | Secret/high/critical/unknown findings quarantine; medium findings produce `ALLOW_WITH_RESTRICTIONS`; low-entropy candidates remain review signals. |
| The shared outcome contract had normalization but no central most-restrictive aggregation helper. | `app/aisl/shared_contracts.py`, `app/aisl/__init__.py` | Detector outputs could be handled inconsistently by downstream composition. | Added `SecuritySignal`, `SecuritySignalAggregate`, and `aggregate_security_signals`; hard-rule signals cannot be loosened by ML/LLM allow signals; high-risk unknown becomes `BLOCK`; aggregate is never an authorization decision. |
| Prompt 3 migration omitted RLS/FORCE RLS and least-privilege service grants. | `migrations/versions/20261209_0010_aisl_prompt3.py` | Backend-only security tables did not have the same explicit database boundary as later AISL tables. | Added RLS/FORCE RLS, revoked client/public access, scoped service-role grants, and append-only triggers for feedback/risk history. |
| Prompt 8 notification test used an action reference that did not satisfy the strict notification contract. | `tests/test_prompt8_notifications.py` | Valid test fixture was rejected by the intended default-deny action-reference rule. | Corrected the fixture to a registered-format reference; did not weaken production validation. |
| Prompt 8 OTP DLP missed phrases such as “Your code is 123456”. | `app/aisl/sensitive_data.py` | A common verification-code phrase could bypass deterministic OTP detection. | Expanded the contextual OTP pattern; the notification and sensitive-data regression tests now pass. |
| Migration tests still asserted the Prompt 10 head (`0010`). | `tests/test_migrations.py` | The test suite contradicted the current Prompt 13 schema chain. | Updated expected single head/current version to `0016`. |
| Prompt 11 metrics test wrote reviewer labels onto alert rows, while production metrics correctly read the append-only `aisl_security_reviews` table; it also contained contradictory FP assertions (`0.5` and `0.0`). | `tests/test_aisl_prompt11_security_monitoring.py` | The test did not validate the actual reviewed-ground-truth metric contract and could not pass when its DB fixture was available. | Reworked the fixture to create a security event and four valid TP/FP/TN/FN review samples through `record_detection_review`; asserted FP=0.5, FN=0.5, accuracy=0.5 and exact label counts. |

### Removed stale duplicate files

The exact paths to delete from the consumer's working copy are listed in `DELETE-FILES-PROMPT14.txt`. They are not silently left as active files in the delivered archive.

## 3. Scope and ownership boundaries

AISL is a security inspection, signal, taint, policy-rule, and evidence layer. It is **not** a second authorization PDP, workflow engine, memory database, provider registry, notification delivery service, or model host.

| Domain | Owner | AISL responsibility | Boundary status |
|---|---|---|---|
| Final action authorization / PDP | AASF | Return security signals, taint, findings, recommended restrictions | VERIFIED at repository interface/unit-test level; live deployment validation pending |
| Browser capture and compact IR generation | NEIA | Inspect raw capture and compact IR; preserve taint/provenance | PROPOSED adapter exists; concrete NEIA capture service is not in this repository |
| Memory persistence / sensitive Vault | UMCS | Screen memory candidates and enforce security signals; use opaque Vault references | UMCS adapters/contracts exist; live Vault credentials and DB path not validated |
| Model-provider registry and provider credentials | CIMS | Consume provider IDs/telemetry; validate model references and model security metadata | Reference boundary exists; operational CIMS feed not connected here |
| Workflow/run/checkpoint state | WORE | Inspect run/step tool actions and return signals | PROPOSED run/step contract; WORE runtime package is absent |
| Intent reliability / task state | IARE | Consume security status at its owned boundary | UNDEFINED / ASSUMPTION; no IARE package or finalized contract present |
| Tool/model orchestration | TOME | Supply trusted execution context and invoke the appropriate gateway | UNDEFINED / ASSUMPTION |
| Notification delivery/lifecycle | SREM | DLP-screen notification content and return security findings | Delivery ownership documented in adjacent contracts; concrete SREM adapter is absent |
| Browser session management | BREM | Inspect browser-session context where explicitly requested | UNDEFINED / ASSUMPTION |
| Data extraction / document lifecycle | DREM | Screen extracted data and preserve taint/provenance | UNDEFINED / ASSUMPTION |
| System reliability / recovery platform | SRE | Consume AISL incidents/signals and own reliability operations | UNDEFINED / ASSUMPTION |

## 4. Detailed status of all 18 components

| # | Component | Code status | Integration/evidence status |
|---:|---|---|---|
| 1 | Prompt Injection Defense | IMPLEMENTED | Deterministic normalized scanning, provenance checks, ingress/orchestrator path; focused tests pass. |
| 2 | Jailbreak Detection & Prevention | IMPLEMENTED | Signature, semantic/intent signal, multi-turn tracking, output guard, compatibility API and versioned policy restored; tests pass. |
| 3 | Untrusted Input & Context Isolation | IMPLEMENTED | Typed source/authority/trust separation, secure context builder, six sections, taint transport; external architecture adapters remain partial. |
| 4 | Sensitive Data Leakage Prevention | IMPLEMENTED | Verhoeff Aadhaar checksum, Luhn payment-card validation, secret/PII masking, legal-review gate, canary and pre-model input DLP; no legal-compliance claim. |
| 5 | AI Output Security Validation | IMPLEMENTED | Strict structured-output validation and output policy guard; live model-provider path not verified. |
| 6 | Tool Call Security | IMPLEMENTED | Tool registry/gateway, argument taint/provenance checks, AASF execution gateway client and browser-source checks; production transport wiring pending. |
| 7 | AI Permission & Policy Enforcement | IMPLEMENTED AS SIGNALS/RULES | AISL rule evaluator only adds restrictions; AASF remains sole final PDP. No OPA/Cedar MVP dependency. |
| 8 | Malicious Content Detection | IMPLEMENTED | URL, redirect, payload, file magic-byte, archive/executable checks and quarantine; real reputation/AV service requires deployment adapter. |
| 9 | AI Memory Security | IMPLEMENTED AS SCREENING | Memory candidate gate and taint/provenance checks; UMCS owns durable memory. |
| 10 | RAG & Knowledge Base Security | IMPLEMENTED AS PIPELINE | Ingestion/retrieval ACL, AASF checks, content/embedding integrity and taint; actual vector store and UMCS data path are injected. |
| 11 | Multi-Agent Security | IMPLEMENTED AS GUARD | Signed/HMAC message envelope, identity binding, replay store ports, delegation checks and mTLS context builders; real transport/certificates/Redis pending. |
| 12 | Model Abuse & Usage Protection | IMPLEMENTED | Rate/token/concurrency/spend limits and CIMS telemetry port; shared Redis/provider telemetry deployment pending. |
| 13 | AI Execution Isolation | IMPLEMENTED AS ADAPTERS | Default-deny Docker runner configuration, resource caps, seccomp/AppArmor profiles and AASF approval evidence; Docker/gVisor/Firecracker not live-verified. |
| 14 | Security Monitoring & Threat Detection | IMPLEMENTED | PostgreSQL event chain, detection rules, alerts, metadata-only OTel bridge and event sink; PostgreSQL runtime not tested here. |
| 15 | Incident Response & Recovery | IMPLEMENTED AS COORDINATOR | P1–P4 workflow, forensic evidence encryption, AASF-gated containment/recovery owner adapters; external owner adapters not live. |
| 16 | AI Threat Modeling & Adversarial Testing | IMPLEMENTED | STRIDE/AI threat model, 15 scenario families, 42 S1–S10 contract probes, finding/remediation lifecycle. Probe suite records `NOT_RUN` without concrete adapters. |
| 17 | Model & AI Supply Chain Security | IMPLEMENTED | CIMS provider references, model/config/artifact review, dependency findings, classifier evaluation, fallback validation; external advisory feed/scanner pending. |
| 18 | Security Policy & Configuration Management | IMPLEMENTED | Versioned Git JSON policy store, lifecycle, checksums, rollback, audit persistence and injected AASF admin gate; production admin gate must be wired. |

## 5. Cross-component integration checklist

| Logical component | Existing implementation | Status |
|---|---|---|
| Security Orchestrator | `orchestrator.py`, `ingress.py`, `runtime.py` | VERIFIED for ingress path; it is not a single automatic fan-in for every optional subsystem |
| Security Event Bus | `AISLEventSink`, `PostgresAISLEventSink` | VERIFIED as append/persist event port; no independent message-broker bus is implemented or required |
| AISL Security Rule Evaluator | `policy_evaluator.py` | VERIFIED; deterministic AISL rules only add restrictions |
| AASF PDP client interface | `aasf_adapter.py`, `policy_enforcement.py`, `app/aasf/integrations.py` | VERIFIED at code interface level; AASF alone authorizes |
| Threat Detection Interface | `interfaces.py`, detector modules | VERIFIED as protocols/adapters |
| Context Taint and Provenance Service | `types.py`, `taint.py`, `taint_transport.py`, `context_boundary.py` | VERIFIED for local transformations; cross-service propagation needs conformance tests |
| Security Findings & Signal Aggregator | `shared_contracts.py` Prompt 14 aggregator | VERIFIED by Prompt 14 unit tests |
| Tool Security Gateway | `tool_security.py` `ToolGateway` | IMPLEMENTED; real CIMS/NEIA/WORE provider wiring pending |
| DLP Gateway | `sensitive_data.py`, `output_validation.py`, `notification_dlp.py` | VERIFIED at local module level |
| Security Telemetry Pipeline | `security_monitoring.py`, `PostgresAISLEventSink` | VERIFIED adapter path; PostgreSQL availability and schema migration still require deployment test |
| Incident Response Coordinator | `security_monitoring.py` incident coordinator/adapters | IMPLEMENTED; downstream owner services remain injected |
| Security Configuration Registry | `policy_management.py`, Git policy versions | VERIFIED at local Git-backed policy layer; authenticated admin integration pending |
| Shared Audit and Evidence Store | PostgreSQL events, policy audit, incident evidence, supply-chain review tables | IMPLEMENTED; database-level live validation pending |

## 6. Internal communication architecture

The implemented path is logical/in-process and adapter-based, not a set of mandatory microservices:

1. External/user/tool content enters through an ingress or a component-specific gateway.
2. Provenance and taint metadata are attached before security scanning.
3. Deterministic injection, jailbreak, DLP, file/URL, tool, memory/RAG, agent, model-abuse, and supply-chain checks emit findings/signals through their respective ports.
4. The Prompt 14 shared aggregator chooses the most restrictive outcome; deterministic hard-rule restrictions cannot be cleared by ML/LLM signals.
5. AISL packages security-only signals and evidence references for AASF.
6. AASF independently evaluates authorization and owns PERMIT/DENY/approval decisions.
7. Safe execution is delegated to the existing owner/gateway (WORE/tool execution) only after AASF authorization.
8. Metadata-only security events are persisted through `PostgresAISLEventSink`; incident actions are routed to the owning architecture and require AASF authorization where they affect execution/data.

## 7. Cross-component data flows

### 7.1 Ingress and context flow

`NEIA capture (PROPOSED) → raw source AISL scan → compact IR AISL scan → taint/provenance derivation → Context Builder UNTRUSTED_DATA segment → Planner`

Raw webpage content is not elevated to trusted instructions. The compact IR remains tainted and data-only. The repository adapter validates both raw and compact IR, but the real NEIA capture implementation is not included.

### 7.2 Tool/action flow

`WORE run/step context (PROPOSED) → AISLAASFProvider inspection → tool/DLP/taint signals → AASF PDP → existing execution gateway`

AISL does not approve a tool call. Missing AASF or required provenance/second-model validation is restrictive. The second-model path is conditional on operation risk, tainted arguments, elevated risk, or unverified provenance; no second model is selected by default.

### 7.3 Memory/RAG flow

`UMCS candidate/document → AISL memory/RAG screening → AASF ownership/authorization checks → UMCS/vector-store persistence or retrieval`

AISL owns screening and provenance signals only. UMCS owns memory and sensitive Vault persistence; the actual vector database remains an injected adapter.

### 7.4 Monitoring/incident flow

`AISL event → PostgresAISLEventSink → hash-chained PostgreSQL event → detection rules/alerts → incident coordinator → AASF authorization → owner adapter (UMCS/WORE/CIMS/AISL/SREM)`

OpenTelemetry is optional metadata-only export. PostgreSQL is the authoritative event store in the MVP design.

## 8. Shared security signal contract

Seven outcomes are supported and versioned:

- `ALLOW`
- `ALLOW_WITH_RESTRICTIONS`
- `REQUIRE_CLARIFICATION`
- `REQUIRE_APPROVAL`
- `QUARANTINE`
- `BLOCK`
- `UNKNOWN`

Rules enforced by the shared contract/aggregator:

- An AISL result is a `SECURITY_SIGNAL`, never an `AUTHORIZATION_DECISION`.
- `is_authorization` remains `false` in contract results and aggregates.
- `QUARANTINE` is containment, not permission.
- Unsupported contract versions and unknown values become `UNKNOWN`.
- Unknown on a high-risk operation becomes `BLOCK`.
- Most restrictive signal wins, independent of signal order.
- A deterministic hard-rule finding remains restrictive even if ML/LLM reports `ALLOW`; ML/LLM may add restrictions but cannot relax the hard-rule result.
- AISL does not remove or loosen AASF restrictions.
- Version migration requires an explicit registered mapping; no implicit fallback mapping exists.

## 9. Database schemas and ownership

### AISL-owned metadata/evidence tables

| Tables | Purpose / ownership |
|---|---|
| `aisl_jailbreak_signatures`, `aisl_jailbreak_feedback`, `aisl_conversation_risk_turns` | Versioned signatures, reviewer feedback metadata, hashed conversation risk history |
| `aisl_policy_evaluation_audit` | AISL rule evaluation audit metadata |
| `aisl_quarantine_objects` | Quarantine metadata and opaque object references; not a second content/object store |
| `aisl_event_chain_heads`, `aisl_security_events`, `aisl_security_alerts`, `aisl_security_reviews` | Hash-chained security events, alerts, reviewed quality samples |
| `aisl_security_incidents`, `aisl_incident_actions`, `aisl_forensic_evidence` | Incident state/action audit and encrypted forensic evidence |
| `aisl_model_security_registry`, `aisl_supply_chain_reviews`, `aisl_classifier_evaluations`, `aisl_contract_migration_records` | Model security metadata, reviews, evaluation evidence, contract compatibility |
| `aisl_security_policies`, `aisl_security_policy_audit` | Versioned AISL policy definitions and append-only audit |
| `aisl_tool_execution_state` | AISL/tool execution deduplication and evidence metadata; not WORE workflow state |

### Explicit non-ownership

- AASF authorization grants, approvals and PDP decisions remain in AASF tables.
- UMCS owns memory persistence and `umcs_sensitive_vault_objects` metadata; actual secrets remain in Supabase Vault.
- CIMS owns provider registry, provider credentials and provider quota state. AISL stores provider references only.
- WORE owns workflow/run/checkpoint state.
- SREM owns notification delivery/lifecycle.
- AISL must not persist raw prompts, raw secret values, raw Aadhaar values, or duplicate external architecture state.

### RLS and migration status

- Prompt 3 metadata tables now include PostgreSQL RLS/FORCE RLS, client-role revocation, backend service-role grants and append-only feedback/risk history triggers.
- Prompt 11/13 migrations contain their own RLS and least-privilege grants.
- Alembic graph now has one head: `0016`.
- PostgreSQL offline SQL generation through `0016` succeeded (1,992 lines generated).
- No database connection was opened and **no migration was applied**.
- Live PostgreSQL policy/grant/trigger behavior still needs a non-production Supabase/PostgreSQL test.

## 10. API and event contracts

| Contract | Status | Notes |
|---|---|---|
| `AISLInspectionRequest` / `AISLInspectionResult` | VERIFIED | Immutable typed request/result, provenance hash, taint labels, outcome and policy version |
| `AISLDetector` / `AISLEventSink` | VERIFIED | Async detector/event ports |
| `AISLSecuritySignal` | VERIFIED | Versioned AISL→AASF signal envelope; no permission field |
| `AISLAASFProvider.inspect(...) -> AISLSignals` | VERIFIED | Returns security facts only; AASF gateway performs final PDP authorization |
| `NEIACapturePort.capture_and_inspect(...) -> NEIAPageSnapshot` | PROPOSED | No concrete NEIA service implementation in this repository |
| RAG vector store port | PROPOSED | Real vector store is injected; ACLs must be applied in storage query |
| UMCS memory/Vault ports | PARTIAL/VERIFIED | Local contracts and adapter tests exist; live Supabase Vault not tested |
| CIMS provider/model/advisory feeds | PROPOSED/PARTIAL | Provider IDs and telemetry ports exist; no live provider feed evidence |
| WORE run/step and execution owner ports | PROPOSED | Existing AASF request includes WORE run/step references; WORE runtime absent |
| Security event contract | VERIFIED | Metadata-only `SecurityEventInput`; append/hash chain and event sink adapter |
| Incident owner adapter contract | PROPOSED | AASF gates action; owner adapters must be connected and verified |

## 11. AASF / IARE / UMCS / CIMS integration

- **AASF — VERIFIED at code boundary:** `AASFExecutionGateway` requires trusted AASF dependencies and calls the existing PDP. AISL provider returns `AISLSignals`; no AISL authorization status is exposed. Live external AASF integration still needs deployment validation.
- **IARE — UNDEFINED / ASSUMPTION:** no IARE package or authoritative interface is present. No new interface was invented.
- **UMCS — PARTIAL:** memory screening and Supabase Vault adapter contracts exist. UMCS remains the only owner of memory and sensitive Vault persistence. Live Vault/database access and recovery/rotation procedures need operator validation.
- **CIMS — PARTIAL:** model security records reference CIMS provider IDs and abuse protection consumes provider quota telemetry through a port. No CIMS-owned provider registry is duplicated. Live provider notifications, terms feeds and advisory data remain pending.

## 12. NEIA compact IR integration report

The `AISLNEIAAdapter` requires a NEIA snapshot containing `source_id`, raw content and compact IR. It:

1. validates source identity;
2. scans raw capture through AISL ingress;
3. scans compact IR through AISL ingress;
4. derives compact IR taint from raw-source taint;
5. passes a data-only segment through `AISLContextBoundary`;
6. rejects blocked/unknown raw or compact content.

The context boundary verifies source kind, exact taint derivation and provenance/result identity. The real NEIA capture port is `PROPOSED`, so end-to-end NEIA conformance remains unverified. Taint propagation through arbitrary third-party summarizers/extractors also needs adapter-specific tests.

## 13. Failure-handling matrix

| Failure | Current control/behavior | Evidence / remaining work |
|---|---|---|
| Classifier unavailable | Deterministic detector remains; exception/unknown state is restrictive; classifier never grants authorization | Unit tests; no production classifier selected |
| Signature DB/policy unavailable | Engine construction or scan becomes error/UNKNOWN; no permissive fallback | Policy file restored; external DB overlay unavailable path needs deployment test |
| Policy evaluator unavailable | PEP/AASF boundary is fail-closed; AISL policy only adds restrictions | Unit tests; live AASF client unavailable |
| AASF PDP unavailable | Gateway raises integration unavailable/denies flow; AISL cannot authorize | Code contract tests; live AASF outage injection pending |
| Supabase Vault unavailable | UMCS adapter requires scoped AASF permit; failure propagates | Fake-adapter tests; live Vault failure/rotation not tested |
| Security event storage unavailable | `PostgresAISLEventSink` raises persistence error; chat gate holds; ingress event failure propagates | Local tests for failure path; PostgreSQL outage injection pending |
| Event duplication | UUID event IDs, append-only event chain and transaction lock | No end-to-end idempotent replay guarantee demonstrated; add operational duplicate-delivery test |
| Queue failure | MVP event path is synchronous PostgreSQL; no separate queue is required | No queue implemented; async queue is post-MVP decision |
| Vector database outage | RAG pipeline requires vector-store adapter; no unsafe in-memory fallback | Adapter exception/failure injection remains pending |
| Antivirus timeout/unavailable | File scanner fails closed/quarantines | Fake scanner tests; real ClamAV daemon unavailable |
| Second-LLM outage | Required high-risk validation rejects/blocks; no bypass | Unit tests; no second model selected |
| Partial component failure | Component-specific guards return restrictive/error results; no global automatic orchestration of every optional subsystem | Integration adapter conformance tests remain pending |
| High latency | Bounded scan/input sizes and execution limits exist | Local microbenchmarks below; network/DB/LLM latency not measured |
| Application restart | DB-backed events persist; some in-memory trackers/replay state require shared Redis/DB adapter | Shared stores are available as ports; actual production wiring and restart test pending |

## 14. Performance report

Local microbenchmarks were run against this Python environment, synthetic inputs, no network and no database. These are engineering observations, not SLAs.

| Operation | Samples | Median | p95 | Mean |
|---|---:|---:|---:|---:|
| Prompt ingress scan, ~500-char benign page | 100 | 1.151 ms | 1.890 ms | 1.274 ms |
| Taint derivation | 1,000 | 0.002 ms | 0.004 ms | 0.003 ms |
| AISL policy evaluation, cache disabled | 1,000 | 0.011 ms | 0.015 ms | 0.013 ms |

Not measured: classifier inference (no classifier selected), second-LLM latency, output validation under live model output, tool execution, PostgreSQL query/event persistence, antivirus, vector search, concurrent distributed workflows, and storage growth. No security control was removed for performance.

## 15. S1–S10 test results

The Prompt 12 registry contains **42 granular probes** across S1–S10. Prompt 14 executed the complete registry through `RedTeamRunner` with no concrete cross-architecture evaluator injected. Result: **42 NOT_RUN, 0 PASS, 0 FAIL**. This is intentionally not reported as success.

| Requirement | Local supporting evidence | S1–S10 probe status |
|---|---|---|
| S1 AASF ownership | AASF PDP/integration tests and Prompt 14 adapter contract test | NOT_RUN as end-to-end contract probe |
| S2 Jailbreak | Prompt 3 jailbreak tests and restored policy/config | NOT_RUN as full probe set |
| S3 Architecture-first / ML supplementary | deterministic default path; classifier not selected | NOT_RUN as full probe set |
| S4 Context isolation / NEIA IR / taint | Prompt 3 isolation and taint tests; NEIA adapter contract | NOT_RUN as live NEIA conformance |
| S5 Policy management / no OPA-Cedar | Prompt 13 policy lifecycle tests; no OPA/Cedar MVP dependency | NOT_RUN as full probe set |
| S6 Malicious content / AV / URL / events | Prompt 7 URL/file/quarantine tests; Prompt 11 non-DB event tests | NOT_RUN as integrated live service probe |
| S7 Aadhaar / DLP | Verhoeff/Luhn and DLP tests; OTP phrase regression fixed | NOT_RUN as full probe set |
| S8 Vault | UMCS scoped permit and fake adapter tests | NOT_RUN as live Vault rotation/recovery |
| S9 Shared contract | Prompt 13 + Prompt 14 seven-outcome, unknown and aggregator tests | NOT_RUN as full probe set |
| S10 Cross architecture | ownership matrix and interface status report | NOT_RUN; several interfaces are explicitly undefined |

## 16. Security testing report

**Executed successfully (final re-run for this delivery):**

- Final AISL-focused suite: **428 passed** (all `test_aisl*.py` modules except Prompt 11's DB-fixture-dependent module).
- Prompt 14 integration/resilience subset: **17 passed** (12 integration-audit tests plus 5 new NEIA/RAG/AASF boundary and outage tests; included in the 428 total, not additive).
- AASF/related regression modules (`test_aasf_pdp`, `test_aasf_integrations`, `test_aasf_approvals`, `test_prompt9_security_contracts`, `test_prompt8_notifications`, `test_prompt8_admin_privacy_backup`): **73 passed**.
- Prompt 11 explicitly selected non-database tests: **5 passed**. The remaining **19 DB-backed tests could not start** because `aiosqlite` is not installed in this execution environment.

- Migration metadata/history/offline checks: **4 passed** across selected tests; Alembic reports one head (`0016`).
- Python compilation of AISL modules, ORM models, migrations and Prompt 14 test: passed.
- ORM registry and Prompt 3 persistence import: passed; 48 registered ORM tables, one jailbreak-signature schema.
- PostgreSQL offline migration SQL through revision `0016`: passed, 1,992 lines generated.

**Blocked / not executed:**

- Two online SQLite migration tests and 19 Prompt 11 DB-fixture tests require `aiosqlite`; the package is listed in `requirements-dev.txt` but is not installed in this execution environment.
- PostgreSQL RLS, FORCE RLS, grants, triggers, advisory locks and Supabase Vault behavior were not exercised against a live database.
- Real ClamAV, reputation provider, vector store, Redis, mTLS transport, model provider, CIMS and NEIA/WORE owner adapters were not available.

## 17. Technology stack report

- Python 3.13 runtime in this validation environment.
- FastAPI application composition and async SQLAlchemy persistence.
- PostgreSQL/Supabase schema, RLS, append-only triggers, advisory locks and hash-chained security events.
- TOML deterministic detection policies; JSON Git-versioned AISL security policies/contracts.
- Local deterministic input normalization, signature detection, taint/provenance and DLP.
- Optional evaluated ML classifier and optional risk-based second LLM; neither is the MVP security boundary.
- Supabase Vault accessed through UMCS adapter; AISL stores opaque references/metadata only.
- Redis ports for replay/usage state; shared production Redis wiring is pending.
- Docker ephemeral execution with seccomp/AppArmor; gVisor/Firecracker/Kata remain advanced future capabilities.
- Optional OpenTelemetry metadata bridge; SIEM/SOAR not MVP dependencies.
- OPA/Cedar are not MVP dependencies.

## 18. MVP implementation roadmap

### A. MVP mandatory

| Capability | Code status | Gate before pilot |
|---|---|---|
| Provenance and taint | Implemented locally | NEIA/WORE/UMCS adapter conformance and end-to-end lineage proof |
| Trusted/untrusted separation | Implemented | Verify every planner/tool path uses typed boundary |
| NEIA compact IR boundary | Adapter implemented | Connect real NEIA capture and test raw+compact IR |
| Deterministic injection rules | Implemented | Verify live source adapters and event persistence |
| Lightweight jailbreak/output guard | Implemented | Configure guard on every production output path |
| Tool security validation | Implemented | Connect actual tool transport, CIMS and AASF |
| AASF integration | Implemented at code boundary | Live PDP allow/deny/outage/approval tests |
| Python/PostgreSQL security rules | Implemented | Live DB schema/RLS/grants/triggers tests |
| DLP + Verhoeff/Luhn | Implemented | Legal review for Aadhaar processing; no compliance claim |
| Supabase Vault | UMCS adapter exists | Live scoped permit, failure, rotation and recovery test |
| PostgreSQL events and alerts | Implemented | Live DB outage, chain integrity, retention and alert test |
| URL/file protection and magic bytes | Implemented | Connect trusted reputation/AV services |
| Executable blocking | Implemented | Production upload path conformance |
| Basic antivirus | ClamAV adapter exists | Configure supported daemon or explicitly disable uploads requiring AV |
| Quarantine | Metadata/service implemented | Connect private object storage and release workflow |

### B. MVP simplified

- Supplementary small ML classifier only after measured accuracy/FP/FN/latency/resource/licence review.
- Risk-based second-LLM validation; no provider is preselected.
- Memory/RAG screening with UMCS-owned storage and actual vector DB adapter.
- Multi-agent message security with authenticated mTLS and shared replay store.
- Abuse protection with shared atomic Redis usage store and CIMS telemetry.
- Incident response procedures with AASF-authorized owner adapters.
- Model supply-chain validation with CIMS provider references and a maintained advisory source.

### C. Post-MVP

SIEM/SOAR, YARA, advanced sandbox detonation, and managed gVisor/Firecracker infrastructure.

### D. Advanced future

OPA only if justified by policy scale; Cloud KMS; custom classifier training. None are MVP dependencies.

## 19. Unresolved decisions / mandatory integration work

1. Provide the authoritative NEIA capture/compact-IR API and conformance tests.
2. Provide finalized IARE, WORE, TOME, SREM, BREM, DREM and SRE interface contracts; do not infer their schemas.
3. Confirm which AASF admin identity/MFA implementation is injected into Prompt 13 policy-management gates.
4. Wire live CIMS model/provider change notifications, provider terms and maintained advisory feed.
5. Verify UMCS Supabase Vault service scope, secret rotation and recovery in a non-production project.
6. Connect actual vector DB and verify tenant/document ACL filters at query time.
7. Configure ClamAV or another supported AV service and private quarantine object storage.
8. Configure production Redis replay/usage stores and mTLS certificates for agent traffic.
9. Verify PostgreSQL migration, RLS, grants, triggers, retention, encrypted forensic evidence and event-chain verification.
10. Complete all 42 S1–S10 probes with concrete architecture adapters; current registry run is 42 NOT_RUN.
11. Confirm Aadhaar legal review and owner approval before any non-protective Aadhaar processing. Technical checksum validation is not legal compliance.
12. Decide whether multi-turn risk history uses a shared store and tenant-scoped pseudonymous key in production; process-local tracker is not multi-instance evidence.

## 20. Final consistency audit

| Requirement | Result |
|---|---|
| All 18 components exist | YES — code/modules present; deployment integration varies |
| No component silently removed | YES — duplicate stale model/migration removed only after confirming active schema/persistence; deletion manifest included |
| AISL is not a second PDP | YES — code contract and aggregator return security signals only |
| AASF is sole final authorization authority | YES at code boundary; live deployment validation pending |
| NEIA compact IR correctly integrated | PARTIAL — adapter preserves taint and validates raw/IR; concrete NEIA service absent |
| Taint survives summarization/extraction | YES in provided taint transport/context contracts; third-party adapter proof pending |
| Dual-LLM is risk-based | YES in decision helper; no second model selected or live-tested |
| ML is supplementary | YES — deterministic rules remain primary; no model selected |
| OPA/Cedar not MVP dependencies | YES |
| Supabase Vault is MVP solution | YES — UMCS adapter boundary; live Vault test pending |
| Aadhaar uses Verhoeff | YES |
| Aadhaar legal review included | YES — explicit legal-review gate; legal approval not asserted |
| PostgreSQL events and alerts exist | YES in schema/service; live PostgreSQL validation pending |
| Seven shared outcomes correctly implemented | YES — Prompt 14 tests pass |
| Shared contract versioning exists | YES — version registry and explicit mapping required |
| Undefined interfaces not presented as finalized | YES — status matrix marks them UNDEFINED / ASSUMPTION |
| Memory ownership remains UMCS | YES |
| Provider registry ownership remains CIMS | YES |
| Workflow state remains WORE | YES |
| Notification ownership remains SREM | YES |
| Required failure-handling/testing preserved | PARTIAL — local fail-closed tests pass; live cross-service failure tests pending |

## 21. Final security decision

**B. NOT READY FOR PILOT — MANDATORY SECURITY REQUIREMENTS REMAIN.**

The local implementation and regression evidence are substantially improved, but the 42 S1–S10 contract probes remain `NOT_RUN` pending concrete external adapters. Live PostgreSQL/Supabase, NEIA compact IR, UMCS Vault, CIMS provider feeds, tool/workflow owners, AV/reputation, Redis/mTLS and incident recovery still require non-production validation. Keep pilot traffic disabled until those gates have evidence and an authorized security owner signs off.

**Migration safety:** all SQL migration files remain unapplied. Do not run `alembic upgrade head` or apply any Supabase SQL until the operator reviews the final migration SQL and explicitly approves it.


## 22. Final Prompt 14 code-vs-integration boundary

The final local delivery adds `test_aisl_prompt14_resilience_conformance.py`, which executes five additional concrete checks: NEIA compact-IR taint preservation, capture identity mismatch rejection, compact-IR injection rejection, RAG vector-store outage propagation without fallback, and AASF security-signal-only boundary. The combined Prompt 14 integration/resilience test modules report **17 passed**.

The following cannot be safely completed as repository-only code because Prompt 14 explicitly prohibits inventing missing interfaces and the owning systems/contracts are not present in this repository:

- Concrete NEIA capture API and signed/verified compact-IR provenance contract.
- Finalized IARE, WORE, TOME, SREM, BREM, DREM and SRE request/response/event schemas.
- Production AASF PDP and admin MFA identity integration.
- Live UMCS/Supabase Vault scope, rotation and recovery evidence.
- CIMS provider/model/advisory feeds and provider change notifications.
- Production Redis/mTLS transport, actual vector database, AV/reputation service and private quarantine storage.
- Live PostgreSQL/Supabase RLS/grant/trigger/retention validation.

These are not marked implemented or verified. S1–S10's 42 cross-architecture contract probes remain **NOT_RUN** in the dedicated `RedTeamRunner` because there are no finalized adapters for those probes. Local component tests are supporting evidence, not a substitute for those cross-service probes. The recommendation therefore remains **B — NOT READY FOR PILOT**.

**Final rerun evidence:** `compileall` passed; AISL regression set **428 passed** (including Prompt 14 integration/resilience subset **17 passed**); AASF/related regression set **73 passed**; selected Prompt 11 non-DB tests **5 passed**; Alembic reports one head (`0016`); offline PostgreSQL SQL generation through `0016` produced 1,992 lines. No database was connected and no migration was applied.


## 23. Prompt 14 follow-up review (delta-archive review)

**Basis:** review of the Prompt 14 delta archive only (15 changed files + docs). The full project tree was not available, so the 428-test AISL suite could not be re-run; only compile checks and a standalone run of the pure `shared_contracts` logic were executed.

| Issue found | Affected files | Impact | Fix |
|---|---|---|---|
| `AISLIngress.inspect` replaced the orchestrator outcome with `QUARANTINE` whenever jailbreak risk was HIGH/CRITICAL. A prior `BLOCK` or `UNKNOWN` (for example detector unavailable) was therefore loosened to `QUARANTINE`, violating "most restrictive signal wins". | `app/aisl/ingress.py`, `app/aisl/shared_contracts.py`, `app/aisl/__init__.py` | A jailbreak signal could make an already-stricter result less strict. | Added `most_restrictive_outcome(...)` and used it in the ingress merge; the outcome can only stay equal or become stricter. |

New test: `test_most_restrictive_outcome_never_loosens_block_or_unknown` in `tests/test_aisl_prompt14_integration_audit.py` (verified standalone against the pure module). Please run the full suite in the real project to confirm no regression in `ingress` consumers. Recommendation remains **B — NOT READY FOR PILOT**.
