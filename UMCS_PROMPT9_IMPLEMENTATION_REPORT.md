# UMCS Prompt 9 — Task Continuity & Context Recovery (report)

## Files
New: `task_recovery.py`, `save_recovery.py`, `recovery_adapters.py`, `PROMPT9_TASK_CONTINUITY_CONTRACT.md`,
3 test files, this report, `FILES-CHANGED-UMCS-PROMPT9.txt`.
Modified: `api/v1/endpoints/umcs.py` (3 routes), `umcs/README.md` (section).

## Integration contracts used
- Existing UMCS: `create_memory` (idempotency key replay, quota, secret guard), `get_memory`,
  `assemble_context`, `MemoryEmbedding` status, `attach_user_context`, retention state sets.
- TOME / WORE / SREM: **UNRESOLVED**. Only `Protocol` ports + DTOs (`TOMEPort`, `WOREPort`,
  `WORERunRef`, `WORECheckpoint`, `StepRecord`, `ExternalVerification`) are defined, clearly marked.
  SREM gets context only; scheduling keys are refused.

## What was implemented
8-step recovery flow; identifier separation; duplicate-action prevention (verify-before-retry, same
idempotency key, mismatch/unknown => BLOCKED); DB/retrieval failure handling (timeouts, safe fallback,
classified errors); save-status tracking; response validation; persistence verification; bounded
idempotent retry; bounded unsaved-memory buffer; exact UI texts; UI-safe recovery view (no checkpoints
or memories as chat).

## Tests actually run
- `test_umcs_prompt9_task_recovery.py` (31) and `test_umcs_prompt9_save_recovery.py` (24): **55/55 passed**,
  executed with a minimal pytest stand-in because pytest/SQLAlchemy could not be installed offline.
  Re-run them with real pytest in your environment.
- `test_umcs_prompt9_adapters.py` (SQLite, real repository): written, **NOT executed** here
  (SQLAlchemy/pydantic/FastAPI unavailable). Routes and adapters are unverified until you run it.
- A real bug (falsy empty buffer replaced by default) was found and fixed by the tests.

## Remaining dependencies
TOME/WORE adapters + `app.state` wiring; SREM consumer of `build_srem_context_payload`; durable save
tracker (new table) if cross-restart tracking is required; PostgreSQL/RLS verification of the adapters;
frontend wiring to show the exact failure text from the new save route.
