# Contracts and data

## API (existing)
| Endpoint | Note |
|---|---|
| POST /api/v1/umcs context assembly | CIMS resolves the model window into `budget_tokens` |
| POST /api/v1/umcs/tasks/{user_task_id}/recover | 503 until TOME and WORE adapters exist |

Proposed, not implemented: `POST /tasks` (prepare), `GET /tasks/{id}` (status),
`POST /tasks/{id}/approvals`, `POST /runs/{id}/reconcile`. All owner-scoped.
IARE answers must report outcome `unknown` as class `UNVERIFIED` and outcome `unverified` as
`PARTIALLY_VERIFIED`.

## Events
| Event | Fields | Status |
|---|---|---|
| IARE_CONTENT_ISOLATED | task_id, source_id, categories, occurred_at, run_id if known | L (port only) |
| IARE_HANDED_TO_WORE | task_id, run_id, source_id, occurred_at | L (port only) |

## Audit
Envelope: `app/security/audit_event.schema.json`. Required identity: task_id, execution_id,
correlation_id. No production code calls `build_envelope` yet.

## Not wired (F2)
| Path | Reason |
|---|---|
| IARE events to SecurityAuditEvent | IAREEngine is not composed in the app; no user UUID or session adapter |
| WORE state changes | no WORE runtime |
| UMCS recovery endpoint | TOME/WORE adapters do not exist |
| UMCS context assembly | request carries no task_id or run_id |
| CIMS, SWIRE, NEIA | not changed in this part |

## Database recommendations (no migration applied)
| Table | Purpose | Key | Status |
|---|---|---|---|
| umcs_idempotency_claims | BBPS duplicate guard | primary key (user_id, idempotency_key) | Implemented in 0027, not applied |
| wore_step_states | durable execution state | unique(user_id, run_id, step_id), version | Proposed, after runtime design |

## JSON schemas
Shared records: `shared_contracts.schema.json`. Others: `reliability/execution_contract.schema.json`,
`action_outcome`, `conflict_record`, `retry_assessment` schemas and `docs/verification/`.
