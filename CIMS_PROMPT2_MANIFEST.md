# CIMS Prompt 2/8: change package

## New files (complete)
- `backend/app/cims/auth/{__init__,crypto,types,models,store,oauth,manager,strategies}.py`:
  Central Authentication Manager, three credential categories, encryption, strategies.
- `backend/app/cims/foundation/rate_limit_models.py`, `throttle.py`: limiter state; 429,
  Retry-After, backoff and queue helpers.
- `backend/app/shared_types/failures.py`: CM8 `FailureClass`, moved to a leaf package because
  importing it from `app.reliability` created a `cims`/`reliability` import cycle.
- `backend/migrations/versions/20261222_0034_cims_auth_rate_limits.py`
- `backend/tests/test_cims_auth.py`, `test_cims_rate_limit.py`
- `docs/cims/CIMS_AUTH_AND_RATE_LIMITS.md`, this manifest.

## Changed files (`TASK.patch`)
- `app/cims/foundation/rate_limit.py`: multi-window, provider-wide, concurrency, 429 penalty.
- `app/cims/foundation/{ports,gateway}.py`: reserve/release/penalize instead of acquire.
- `app/cims/foundation/registry.py`: old `RateLimitRow` removed.
- `app/db/models/cims_foundation.py`: registers the new models.
- `app/reliability/retry.py`: re-exports `FailureClass` from `shared_types`.
- `.env.example`: encryption key variable names (empty).
- Tests: migration head 0034, table and grant lists, limiter fake.

## Test report (backend, Python 3.12, PostgreSQL 16 with pgvector, throwaway database)
- `TEST_POSTGRES_URL=... python -m pytest`: 2625 passed, 8 skipped.
- `ruff check .`: passed. `mypy`: no issues in 296 source files.
- Not run: Supabase, real providers, frontend build (no frontend change).
