# Problem 2, Prompt 7 — Architecture validation (Part 1 of 2)

Status words: **Designed** (documented), **Local** (stated local tests passed),
**Real** (authorized real-world testing). Nothing in Problem 2 is Real.

> Part 2 update: F1, F4, F5, F6, F9 addressed; F2 and F3 partial; F7 documented; F8 proposed.
> The table below records the Part 1 state. See PROGRAM.md.

 Findings from the current source

| # | Severity | Finding | Owner | Action (Part 2) |
|---|---|---|---|---|
| F1 | High | No WORE runtime in `backend/app`; `current_state` in the execution schema is unfixed | WORE | State machine design, then code |
| F2 | High | IARE/WORE/UMCS do not emit audit envelopes or carry run IDs end to end | WORE, IARE | Wire after F1 |
| F3 | High | `DuplicatePaymentGuard` has no production implementation; `AASFApprovalVerifier` has no test | BBPS, UMCS | UMCS-backed guard and tests |
| F4 | Medium | Package cycle `aasf -> security -> aisl -> aasf`, with `neia` in the same group | AASF, AISL | Move shared types to a leaf module |
| F5 | Medium | `umcs/model_context_config.py` holds Gemini model values; UMCS must be provider-independent | UMCS, CIMS | Move to CIMS, keep token budget input generic |
| F6 | Medium | `recovery_status` (execution schema) and UMCS `RecoveryStatus` are different concepts with one name | UMCS, WORE | Rename the UMCS type |
| F7 | Medium | `UNVERIFIED` differs: verification `unverified` maps to `PARTIALLY_VERIFIED`; verification `unknown` maps to `UNVERIFIED` | IARE | Keep the mapping, document it in the API |
| F8 | Medium | No approved timeout values for component calls | each caller | Approve and configure |
| F9 | Low | Provider status is only `Admission` in CIMS | CIMS | Adopt `ProviderStatus` |

F4 is package-level coupling found by static analysis; it was not shown to break imports.

## 2. Component responsibility and status

| Component | Owns | Code | Classification | Level |
|---|---|---|---|---|
| IARE | task preparation, result verification | `app/iare`, `app/cctde` | Existing | Designed |
| SRE | suggestion lifecycle | `app/sre` | Existing | Designed |
| AISL | injection detection | `app/aisl` | Existing | Designed |
| AASF | authorization | `app/aasf` | Existing | Designed |
| WORE | execution state | none | Newly required | Designed (partial) |
| UMCS | memory, state storage | `app/umcs` | Existing, modify (F5, F6) | Designed |
| CIMS | provider gateway | `app/cims` | Existing, modify (F9) | Designed |
| NEIA | browser | `neia/`, `app/neia` | Existing | Designed |
| SWIRE | retrieval | `app/swire` | Existing; no search provider | Designed |
| BBPS | partner integration | `app/bbps` | Deferred (no partner) | Designed |
| Shared contracts | records, enums, ownership | `app/contracts` | New, not wired into callers | Local |

"Existing" means code is in the repository. Earlier prompts' tests were not run in this pass,
so those components are not marked Local here.

## 3. Communication architecture

The source of truth is `backend/app/contracts/ownership.py` (callers, schemas, retry owner,
error behaviour, security, audit, timeout). The designed graph is acyclic. `implemented`
there means the callee exists, not that the two sides are wired. The design routes NEIA
side effects through WORE and AASF; current `app/neia` also imports AASF approvals directly.

## 4. Shared contracts

`app/contracts/shared.py`: Task, Evidence, Authorization, Execution, Provider, Suggestion.
`app/contracts/enums.py`: existing enums re-exported; schema version `1.0`, same-major
compatible. Approval, recovery and execution values come from
`execution_contract.schema.json`. `ProviderStatus` is new.

## 5. Acceptance criteria (Prompt 7 section 10)

**Met** needs a test run in this pass. **Code present** means it exists but was not re-run.

| Criterion | Status |
|---|---|
| Short commands become structured, verifiable subtasks | Code present (`cctde`) |
| Selective, safe history retrieval | Code present (`umcs`); not wired to IARE end to end |
| Missing information not fabricated; ambiguity asks | Code present (`cctde`, `language`) |
| Traceable evidence; database/API checks | Code present; no real source adapter |
| Booking multi-source hierarchy; explicit conflicts | Code present (`verification`, `reliability`) |
| NEIA retrieves web content; retrieval is not proof | Code present; no search provider (**unmet end to end**) |
| Lightweight SWIRE; AI and deterministic split | Code present |
| Gemini test-only; models selectable; CIMS owns providers | Code present; **unmet** for UMCS independence (F5) |
| Four evidence classes; confidence scoring deferred | Code present |
| Hindi, English, Hinglish; original STT preserved | Code present (`language`); no real STT |
| IARE/SRE separate | **Met** (import conformance) |
| Suggestion acceptance is not authorization | **Met** for the shared contract |
| AISL owns injection detection; AASF owns authorization | Code present |
| WORE owns execution transitions | **Unmet** (F1) |
| UMCS owns durable execution storage | **Unmet** end to end (F2) |
| BBPS not required for MVP | Code present |
| No uncontrolled retries; manual retry keeps state | Code present; **unmet** end to end (F1) |
| Critical actions need authorization | Code present; BBPS verifier untested (F3) |
| External content cannot override instructions | Code present |
| No infinite loops on API failure | Code present (bounded retry) |
| Duplicate external actions prevented | **Unmet** for BBPS production (F3) |
| Completion verified before reporting | Code present; not wired to a runtime |
| Monitoring and auditability built in | **Unmet** (F2) |
| Token optimization keeps controls | Code present; no measured savings |

## 6. Not done in this part

Diagrams, detailed architectures (section 7), database and API contracts, roadmap, test and
real-world plans, risk register, assumptions, MVP/production split, completion report, and
fixes for F1-F9.

## Update
F3 duplicate guard: implemented (0027), not wired. F8: values approved, see TIMEOUTS.md.
