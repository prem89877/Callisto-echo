# CCTDE: Problem 2, Prompt 1/7

Contextual Command Understanding & Task Decomposition Engine.
Code: `backend/app/cctde/`. Tests: `backend/tests/test_cctde.py`.

## 1. Architecture and existing components

One module inside the shared backend. CCTDE plans; it does not authorize, execute or store.

| Component | Status in this repo | CCTDE use |
|---|---|---|
| AASF (PDP, flow lists, risk catalogue) | Existing | Reused: allowed actions, risk, approval |
| UMCS (context assembly) | Existing | Behind `ContextPort`; adapter not written |
| AISL (input security) | Existing | Behind `ScreenPort`; adapter not written |
| CIMS (model access) | Contracts only | Behind `LLMPort`; adapter and prompt not written |
| Booking provider / portal | Missing | Behind `BookingPort` |
| WORE (workflow, run/step state) | Missing | Consumes `TaskSpecification` |
| SWIRE, Native Browser evidence | Not wired | Later prompts |

The five user flows are values of `Subtask.flow`, not five backends. Users never pick one.

## 2. Pipeline and input understanding

`input -> AISL screen -> UMCS retrieval -> LLM -> strict parse -> grounding -> booking check ->
missing info -> subtasks` then `AASF -> WORE execution -> result verification ->
check_response`.

Text and voice transcripts use the same `command` string; speech-to-text is outside CCTDE.
Short, Hinglish, incomplete and follow-up commands are interpreted by the LLM using recent user
turns. References such as "wahi booking" count only after evidence or a lookup confirms them.

## 3. Context retrieval

CCTDE asks `ContextPort` for relevant, budgeted context per command; it never sends full history.
The adapter maps UMCS `assemble_full_context` output to `Evidence` (long-term and short-term
items as `umcs_memory`), and other owned records to their real `SourceType`. Evidence belonging
to another user is dropped again inside CCTDE.

## 4. Contextual detailization

| Spec item | Where |
|---|---|
| Intent, entities, identifiers, dates, locations, constraints, preferences | `intent`, `fields` |
| Expected outcome, required tools | `Subtask.expected_output`, `Subtask.action` |
| Missing information, dependencies | `missing`, `questions`, `depends_on` |
| Approval and verification | `requires_human_approval`, `verification_conditions` |

Provenance is recomputed by the application: `explicit` (value literally in the user's words),
`trusted_retrieved` (matches trusted evidence), otherwise `inferred`. A critical identifier or
amount with no source rejects the whole output. An amount needs the user's words or an
authoritative source observed within 5 minutes.

## 5. Missing information

1. Take the model's list plus application-required inputs per action.
2. Fill from trusted context only if it gives exactly one value.
3. Otherwise ask once (`provide: <name>`). Inferred values never satisfy a side-effect step.
4. A value produced by an upstream read-only step is not asked for.

## 6. Task decomposition

Subtasks form a DAG (sequential, parallel, conditional, dependent). Cycles and dangling
references are rejected. The application, not the model, sets risk, side effects, approval,
preconditions, verification, retry, failure handling and idempotency key. Subtasks are released
only when the status is `ready_for_authorization`. WORE owns ordering, execution and run/step
IDs. `ready_for_authorization` is not a permit: every step still goes to AASF.

## 7. Existing-data validation (cancellation)

| Outcome | Condition | Plan status |
|---|---|---|
| A `no_verified_booking` | Lookup worked, nothing matched | `nothing_to_do` |
| B `already_cancelled` | Fresh records, all cancelled | `nothing_to_do` |
| C `one_active` | Exactly one fresh active | `ready_for_authorization` |
| D `multiple_active` | More than one active | `needs_clarification` |
| E `status_unavailable` | Lookup failed, stale or unknown | `verification_unavailable` |

A is worded "no verified booking found", never "no booking exists".

## 8. LLM / application responsibility matrix

| LLM | Application |
|---|---|
| Language, entities, context interpretation | Schema and data validation |
| Task and dependency proposal | Permissions and policy (AASF) |
| Ambiguity, document interpretation | Calculations, approval, tool allow-list |
| Suggestions and explanations | Execution state (WORE), duplicate prevention |
| | Result and claim verification |

## 9. Hallucination prevention layers

1. Grounded input: only retrieved evidence reaches the model.
2. Closed schema: no key for identity, approval, risk or status.
3. Tool allow-list from AASF flow lists.
4. Provenance recomputed; fabricated identifiers and evidence IDs rejected.
5. Booking facts come only from the lookup.
6. `check_response` checks drafted replies before they are sent.
7. Monitoring: pass a `Counter` to `check_response`; plan rejections appear in `findings`.

This does not guarantee zero hallucination.

## 10. Claim-to-evidence structure

`Claim(kind, field, value, evidence_ids)` with kind `retrieved`, `verified`, `inference`,
`recommendation` or `unknown`. `retrieved` needs cited evidence with the same value; `verified`
also needs a provider, portal or action-ledger source. A completion statement needs a verified
claim whose value is a completion status.

## 11. JSON contracts

Model output: [`llm_output.schema.json`](llm_output.schema.json), enforced by `parsing.py`
(also enforces the graph and flow/action rules that the schema cannot express).

## 12. Integration interfaces

Python: `ports.py` and `contracts.py`. TypeScript: `types/cctde.ts`. No HTTP endpoint yet.

## 13. Error handling

| Case | Result |
|---|---|
| Empty input, AISL block or AISL failure | `rejected` (fail closed) |
| Context or model failure | `verification_unavailable` |
| Booking lookup failure | `verification_unavailable` |
| Invalid JSON, schema, graph, tool or identifier | `rejected` with a safe code |

No automatic retry of the model call.

## 14. Test cases

See `backend/tests/test_cctde.py`: booking outcomes, stale and foreign records, fabricated
identifier, injected keys and tools, cycles, missing values, memory not trusted, upstream values,
blocked input, false completion, idempotency stability, schema parity.

## 15. Acceptance criteria

- No side-effect subtask is released with an unverified or inferred required input.
- No subtask is released unless the status is `ready_for_authorization`.
- Every money, booking, legal or unknown action requires human approval.
- A failed or stale lookup never produces "no booking" or "cancelled".
- Another user's evidence or booking is never used.
- A drafted reply with a violation is not sent.

## Completion report

- **Designed:** all 15 deliverables above.
- **Implemented:** contracts, parser, grounding, missing info, decomposition, booking
  resolution, claim and reply checks, ports, TypeScript types, schema.
- **Needs modification later:** none of the existing runtime code was changed.
- **Gaps:** no LLM prompt, port adapters, API endpoint, persistence or metrics export.
- **Limitations:** the reply scan is regex based. It misses names, policy wording, non-ISO
  dates, Devanagari completion phrases and numbers written in words. "Explicit" is a literal
  match, so a normalised value ("kal" to a date) stays inferred and a side-effect step asks
  again. Negated sentences ("not cancelled") are also flagged.
- **For Prompt 2/7:** UMCS, AISL, CIMS, WORE and booking adapters; evidence freshness rules per
  field; verification sources per flow.
