# Prompt 9 — Task continuity & context recovery contract

## Ownership (unchanged)
| Owner | Owns |
|---|---|
| TOME | `user_task_id`, task title/description/metadata, user-facing task status |
| WORE | `run_id`, `step_id`, execution status, completed/pending steps, checkpoints, approvals, failure/retry state |
| UMCS | `memory_id`, memory references, history, preferences, context used to rebuild the LLM working context |
| SREM | schedules, recurrence, triggers, reminder delivery, `occurrence_id` |

UMCS reads TOME/WORE data and passes it through unchanged. It never writes task or run state, never
transitions a workflow and never decides to resume. `RecoveryResult.resume_candidate_step_id` is
advisory; WORE decides. Reconstructing context never marks an execution complete
(`execution_marked_complete` is always `False`).

## Unresolved integration contracts (adapter interfaces only — nothing invented)
No TOME, WORE or SREM API exists in this repository. The platform owner must implement:

- `TOMEPort.get_user_task(owner_user_id, user_task_id) -> Mapping | None`
- `WOREPort.get_run_for_task(owner_user_id, user_task_id) -> WORERunRef | None`
- `WOREPort.get_latest_checkpoint(owner_user_id, run_id) -> WORECheckpoint | None`
- `WOREPort.verify_external_step(owner_user_id, run_id, step) -> ExternalVerification`
  (WORE, or the architecture that owns the external effect, answers `CONFIRMED_DONE`,
  `CONFIRMED_NOT_DONE` or `UNKNOWN`; errors/timeouts are treated as `UNKNOWN`)
- DTO shapes `WORERunRef`, `WORECheckpoint`, `StepRecord` in `task_recovery.py` are the minimum UMCS
  needs; WORE must map its own data onto them (including optional `memory_refs`).
- SREM: UMCS only supplies `build_srem_context_payload(...)`; scheduling fields are refused.
- Wire adapters onto `app.state.umcs_tome_port` / `app.state.umcs_wore_port`; until then
  `POST /umcs/tasks/{user_task_id}/recover` answers 503 `recovery_ports_unavailable`.

## Identifiers
`user_task_id` (TOME), `run_id`/`step_id` (WORE), `memory_id` (UMCS), `occurrence_id` (SREM) are
validated as opaque ids and never substituted for each other (same value for two kinds, or a
checkpoint for a different run, blocks recovery).

## Recovery outcomes
`RECONSTRUCTED`, `CONTEXT_ONLY` (task has no run), `DEGRADED` (memory fallback), `BLOCKED`
(missing task/checkpoint, lookup failure, unverified or mismatching external state,
reconstruction failure, identifier confusion). Blocked results never repeat anything.

## Duplicate-action prevention
Completed steps are listed as `DO_NOT_REPEAT` in the working context. In-flight/failed steps with an
external effect are verified first: done → completed; not done → retry with the SAME idempotency key;
unknown → blocked. A checkpoint that says done while the world says not done is a mismatch block.

## Save recovery
Validate DB response → verify by re-read → bounded retry (same idempotency key) → unsaved memory held
in a bounded in-process buffer (TTL 15 min, never logged). Only a verified save is reported as saved.
Failure text is exactly `Something went wrong. Try again.`; success text is `Memory saved.`

## Limits / remaining dependencies
- Save tracker and unsaved buffer are per-process; a restart loses them. Durable tracking needs a new
  table/migration (not added).
- Context loader returns task-linked long-term memory only inside the existing assemble limit plus
  WORE-supplied `memory_refs`.
- PostgreSQL/RLS behaviour of the new adapters needs deployment verification (tests use SQLite).
