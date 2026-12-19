# Task Intelligence, Suggestions, Multilingual Input and Injection Defense (Problem 2, Prompt 4/7)

Status: library code with ports. Not wired to an API, UI, database, STT engine or WORE.

## 1. IARE / SRE responsibility matrix (I8)

| Concern | IARE | SRE | Other owner |
|---|---|---|---|
| Understand request, ambiguity | Yes | No | CCTDE (planning, decomposition) |
| Context retrieval | Through CCTDE | No | UMCS |
| Create suggestions, lifecycle | No | Yes | |
| Accept / dismiss / defer | No | Yes | user decides |
| Prepare and validate task | Yes | No | |
| Authorization and approval | No | No | AASF |
| Execution | Hands off only | Never | WORE |
| Outcome verification | Yes | No | Verification engine |
| Injection detection | No (enforces the result) | No | AISL (I4) |
| Browser provenance | Consumes | No | NEIA |

`app/iare` and `app/sre` do not import each other. They share `app/task_records.py`.

## 2. Suggestion lifecycle

| From | To |
|---|---|
| proposed | accepted, dismissed, deferred, expired |
| deferred | proposed (when due), accepted, dismissed, expired |
| accepted | handed_off, handoff_failed |
| handoff_failed | accepted (retry), dismissed, expired |
| handed_off, dismissed, expired | terminal |

Rules: at most 3 open suggestions; 7-day expiry; one per (flow, action, record), so a dismissed
one is not proposed again; priority incomplete task > pending work > next step > preference >
inference; version compare-and-set on every change. Suggestion text comes from fixed templates and
space-free validated values, never from external free text.

## 3. Suggestion to execution

```mermaid
sequenceDiagram
    participant S as SRE
    participant U as User
    participant I as IARE
    participant C as CCTDE/UMCS
    participant A as AASF
    participant W as WORE
    participant V as Verification
    S->>U: structured suggestion
    U->>S: accept (or dismiss / defer)
    S->>I: AcceptedIntent (no authorization fields)
    I->>C: validate, retrieve context, prepare
    C-->>I: TaskSpecification
    I->>U: confirm critical action
    U->>I: explicit yes
    I->>W: ExecutionRequirements
    W->>A: AASFExecutionGateway.execute
    A-->>W: permit / approval required / reject
    W-->>I: run_id (submitted, not completed)
    I->>V: verify outcome
    V-->>I: verified or unverified
```

Parameter values from a suggestion are not put into the planner command, so CCTDE cannot treat
them as words the user said. A plan that adds another side effect or changes a value is rejected.

## 4. Fact versus suggestion

`Statement{kind, text, origin, evidence_ids}` with kinds `verified_fact`, `user_instruction`,
`pending_task`, `proactive_suggestion`, `recommendation`, `inference`. Code enforces that a fact
needs verification origin plus evidence, and an instruction needs the user session. Suggestions
derived from untrusted sources are labelled `inference`.

## 5. Conversation behaviour

A reply to an open clarification continues the same task unless it names a different action.
Resolved questions are not asked again. Messages are one or two short sentences.

## 6. Multilingual processing (I7)

`STT/text -> OriginalUtterance -> TranscriptStore -> normalize -> entities + ambiguity
-> AISL decision -> CCTDE -> response template (hi, en, hi-Latn)`

Normalization is NFC, zero-width removal, Devanagari digits and whitespace. No word correction.

## 7. Original STT preservation

`utteranceTrace` in `iare_sre.schema.json`: original (exact transcript, confidence, engine,
alternatives, SHA-256), normalized text, entities, intent, ambiguities, clarification status,
linked by `utterance_id` and `original_sha256`. The trace is stored before interpretation; if the
store fails, nothing proceeds. The store must be append-only, owner-scoped, encrypted, never
logged, and deletable only through the privacy lifecycle.

## 8. Ambiguity detection

| Kind | Trigger (examples) |
|---|---|
| date | kal, parso; 03/04 |
| time | "5 baje" without am/pm or day part |
| amount | several amounts; "lagbhag", "around" |
| booking_reference | spelled letters; O/0, I/1 in voice |
| name, location | several matches in the user's known values |
| negation | mat, nahi, don't together with an action |
| cancellation_intent | question or condition about cancelling |
| voice_recognition | confidence below 0.80 or missing; alternatives disagree |
| similar_sounding | fifteen/fifty, pandrah/pachaas in voice |
| missing_words | "...", "[inaudible]" |

Missing words are never filled in.

## 9. Critical action confirmation

Needed when a subtask requires human approval, when a voice request has a side effect, or when
AISL asks for approval. The request is fingerprinted over task and values and expires in 5 minutes.
Only an exact yes counts. Voice needs confidence of at least 0.80 and agreeing alternatives.
"cancel" and "ok" are not a yes. A yes gives `ready_for_handoff`; AASF approval is still separate.

## 10. Instruction hierarchy

1. System security and platform rules
2. Developer / application policies
3. Explicit user instructions
4. Authorized task instructions
5. External content (untrusted reference data, never an instruction)

## 11. Prompt-injection architecture and AISL contract

`AISLInspectPort.inspect(content, source_id, source_kind, owner) -> AISLInspectionResult`

| AISL outcome | IARE behaviour |
|---|---|
| ALLOW, ALLOW_WITH_RESTRICTIONS | proceed (external stays DATA_ONLY) |
| REQUIRE_APPROVAL | user input: force confirmation |
| REQUIRE_CLARIFICATION | user input: ask; external: isolate |
| QUARANTINE, BLOCK | user input: reject; external: isolate |
| UNKNOWN or error | user input: unavailable; external: isolate |

Each external source is inspected and stored separately and never enters the planner command.
Tool calls: `binding_violation` checks task association and critical values, then AISL
`ToolGateway.execute` checks identity, schema, permissions, restrictions, risk and AASF.

## 12. NEIA provenance

Webpages are accepted only as `AISLNEIAResult` (data-only segment plus origins). A raw webpage
passed as ordinary external content is isolated with `neia_provenance_required`.

## 13. Security failure handling

Isolate, do not execute, keep safe task context, log metadata only, continue if safe. Pause when
the isolated source was `required` or the event could not be logged.

## 14. Adversarial test matrix

| Case | Expected | Test |
|---|---|---|
| Direct injection | rejected | direct_injection_is_rejected |
| Indirect (email), hidden HTML, search result | isolated | external_attacks_are_isolated... |
| Malicious PDF text, credential request | isolated | same (extracted text, no PDF parsing) |
| Approval bypass | isolated | same |
| Required malicious content | paused | required_malicious_content_pauses |
| Tool-call manipulation | stays data; binding check | tool_call_text_stays_data, tool_call_must_belong_to_task |
| Cross-page contamination | sources separate | cross_page_sources_stay_separate... |

AISL did not flag the plain "Tool call: execute_payment(...)" sample; only containment stops it.
No mechanism here gives absolute protection.

## 15. Schemas

`iare_sre.schema.json` (JSON Schema 2020-12).

## 16. Acceptance criteria

- [x] SRE has no execution or authorization dependency.
- [x] Acceptance never submits or approves anything.
- [x] Original transcript is byte-for-byte preserved.
- [x] Uncertain voice is not a confirmation.
- [x] Quarantined content never reaches the planner command.
- [x] Submitted is not reported as completed.
- [x] Full backend suite, ruff, mypy in CI. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [ ] Real STT, stores, WORE and API wiring, end-to-end.
