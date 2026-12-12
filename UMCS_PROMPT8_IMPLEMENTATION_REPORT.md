# UMCS Prompt 8 — Implementation Report

## Files changed

### New files
- `backend/app/umcs/model_context_config.py` — model registry with UNVERIFIED Gemini entries.
- `backend/app/umcs/token_budget.py` — token estimation + priority allocation.
- `backend/app/umcs/context_assembly.py` — full assembly pipeline.
- `backend/app/umcs/PROMPT8_CONTEXT_ASSEMBLY_CONTRACT.md` — contract doc.
- `backend/tests/test_umcs_prompt8_context_assembly.py` — Prompt 8 tests.

### Updated files
- `backend/app/umcs/schemas.py` — added `ContextAssemblyRequest` / `ContextAssemblyResponse`.
- `backend/app/core/config.py` — added `UMCS_CONTEXT_*` settings.
- `backend/app/api/v1/endpoints/umcs.py` — added `POST /umcs/context/assemble`.
- `backend/app/umcs/lifecycle.py` — added thin `assemble_full_context` delegate (lazy import, avoids circular import).
- `backend/.env.example` — added new env vars.
- `backend/app/umcs/README.md` — documented the pipeline.
- `backend/DEPLOYMENT.md` — documented model config + unverified-quota warning.
- `docs/umcs/UMCS_MANUAL_CHECKLIST.md` — added Prompt 8 manual checks.
- `backend/tests/test_umcs_foundation.py` — added route + lifecycle entry assertions.
- `backend/tests/test_umcs_prompt6_retention.py` — added assembly behaviour assertions.

## Context pipeline implementation

1. Resolve model config from the registry (unknown ids fall back to the UNVERIFIED default).
2. Build a `TokenBudget` (caller override, else model window) with reserved system/user tokens and a 90% safety margin.
3. Retrieve conversation-scoped short-term context and eligible long-term memory via `lifecycle.assemble_context` (vault-linked and CONFIDENTIAL/SECRET memories are already excluded).
4. Strip sensitive/vault fields and deduplicate by `content_sha256`.
5. Allocate budget: critical tiers (system, user command, TOME, WORE) are never dropped — overflow is reported; lower tiers (security, temporary, long-term, short-term) are dropped in priority order and flagged in `truncated_sections`.
6. Return the structured bundle with non-sensitive metrics; only counts/token totals are logged.

## Verification (against callisto-echo.zip)

- Prompt 8 files overlaid on the project: all 18 tests in
  `test_umcs_prompt8_context_assembly.py`, the 4 new assertions in
  `test_umcs_prompt6_retention.py` and the route/lifecycle assertions in
  `test_umcs_foundation.py` pass.
- Full backend suite: the same 89 tests fail before and after Prompt 8 (no
  regressions); 22 additional tests pass with Prompt 8.
- New Prompt 8 source and test files pass `ruff check` with the project config.

## Pre-existing issue (not part of Prompt 8, not changed)

On the SQLite test dialect `attach_user_context` (app/db/rls.py) raises
"must be called before the session is used" when a session that already ran a
query/refresh is reused for a second UMCS call, because it checks
`in_transaction()` before checking the dialect. This makes ~21 older UMCS
tests fail with SQLAlchemy 2.0.59 and is unrelated to Prompt 8 (PostgreSQL is
unaffected). Prompt 8 tests avoid it by seeding each memory in its own session.
