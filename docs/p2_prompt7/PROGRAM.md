# Program records

## Decision register
| ID | Decision | Status |
|---|---|---|
| P7-1 | WORE states are the execution-contract outcomes | implemented |
| P7-2 | Sensitive-data detector lives in `security`; AISL re-exports it | implemented |
| P7-3 | Browser provenance lives in leaf `shared_types` | implemented |
| P7-4 | Model window metadata lives in CIMS | implemented |
| P7-5 | ProviderStatus is derived from Admission | implemented |
| P7-6 | Idempotency claim table | approved, implemented, not applied to any database |
| P7-7 | Timeout values | approved; partly wired, see TIMEOUTS.md |

The I1-I10 decisions remain mandatory; their full text is not restated here.

## Timeouts (F8), approved; see TIMEOUTS.md
| Call | Proposed seconds |
|---|---|
| AASF decision, AISL inspection, UMCS read or checkpoint | 5 |
| CIMS model call | 60 |
| SWIRE and NEIA page retrieval | 30 |
| Source verification lookup | 15 |
| BBPS call | set from the partner contract |

These are engineering starting points, not measurements.

## Dependency map
```mermaid
flowchart LR
  neia --> aisl --> aasf --> security --> shared_types
  neia --> aasf
  neia --> security
  neia --> shared_types
  aisl --> security
  aisl --> shared_types
  reliability --> aisl
  wore --> reliability
```
Guarded by `tests/test_p2_prompt7_conformance.py` (no package cycles).

## Indexes
Specifications: ARCHITECTURE_VALIDATION, ARCHITECTURE, CONTRACTS_AND_DATA, MIGRATION_PROPOSAL,
PROGRAM. Schemas: see CONTRACTS_AND_DATA.

## Research references
- OWASP Top 10 for LLM Applications (prompt injection is LLM01), checked by web search on
  17 Dec 2026: https://genai.owasp.org. No other external source was verified in this pass.

## Roadmap
1. Approve P7-6 and P7-7. 2. WORE runtime and durable store. 3. Compose IARE in the app and
wire audit. 4. Real source and search adapters. 5. Authorized real-world tests.

## Risk register
| Risk | Impact | Mitigation | Status |
|---|---|---|---|
| No WORE runtime | no execution | roadmap 2 | open |
| Duplicate payment | financial | keep BBPS inactive until guard | open |
| Missing audit producers | weak traceability | roadmap 3 | open |
| Unverified model limits | overflow or cost | verify before production | open |
| Injection bypass | unwanted action | AASF approval | residual |
| Existing CI failures | red pipeline | see completion report | open |

## Assumptions
Section 8 field names are assumed. Single-process MVP for provider status. Repository code is
the source of truth.

## MVP and production
| MVP | Production needs |
|---|---|
| prepare, ask, verify, draft; no payment | WORE runtime and store, idempotency, audit, shared rate-limit store, real adapters, PostgreSQL and security testing |

## Testing architecture
Unit and pure logic, AST conformance, contract tests, SQLite API tests, then PostgreSQL with
pgvector (CI), browser tests, and authorized real-world tests (none done).

## Future real-world checklist
- [ ] Authorized provider or partner access and written scope
- [ ] PostgreSQL RLS and concurrency run
- [ ] Verified model limits and quotas
- [ ] Real approval journey, timeout and reconcile drills
- [ ] Hindi, English and Hinglish with real STT
- [ ] Security review of audit, redaction and injection handling

## Unresolved limitations
No WORE runtime, durable state, idempotency guard, search provider, real STT or source
adapters. Mermaid diagrams were not rendered in this pass.

## Final acceptance checklist
| Item | Designed | Locally tested | Real-world |
|---|---|---|---|
| F1 state machine | yes | pure logic | no |
| F2 task_id/run_id | yes | IARE event field only | no |
| F3 approval verifier | yes | binding logic, fake provider | no |
| F3 duplicate guard | yes | written, not run | no |
| F4 cycle removal | yes | conformance | no |
| F5, F6, F9 | yes | yes | no |
| F7 mapping | yes | existing tests | no |
| F8 timeouts | partly | written, not run | no |
| Documents | yes | schema check only | no |

## Completion report
F1, F4, F5, F6 and F9 done; F2 partial; F3 partial; F7 documented; F8 proposed.
Sandbox run: 2107 passed, 51 skipped (mostly PostgreSQL), 2 failed. Those 2 also fail without
this change: tests read `docs/verification/` but the folder is `docs/verfication/`.
Also present before this change: ruff reports 2 issues (`bbps/guard.py`, `tests/conftest.py`)
and mypy 1 (`bbps/guard.py`), so CI would fail on them.
Not run: PostgreSQL tests, frontend, browser, Docker.

## Follow-up: approved items
Done: migration 0027 and guard, timeout settings (one new call path wired), rename to
`docs/verification/`, the known ruff and mypy findings (fixed by inspection).
The sandbox run figures above are from before this follow-up. In this follow-up only Python
byte-compilation ran; **ruff, mypy, pytest and PostgreSQL tests were not run** (not installed,
no network). CI must confirm them.
