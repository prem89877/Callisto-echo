# CIMS Prompt 3/8: change package

## New files (complete)
- `backend/app/cims/compat/__init__.py`: package.
- `.../compat/contracts.py`: API and page contracts, drift detection, states.
- `.../compat/errors.py`: provider errors to shared `FailureClass`.
- `.../compat/diagnostics.py`: redacted events, WORE/BREM/AISL signal ports.
- `.../compat/store.py`: state machine, two tables.
- `.../compat/executor.py`: guarded execution and revalidation.
- `.../compat/fallback.py`: controlled fallback.
- `backend/migrations/versions/20261222_0035_cims_compatibility.py`
- `backend/tests/test_cims_compat.py` (fixtures inline)
- `docs/cims/CIMS_COMPATIBILITY.md`, this manifest.

## Changed files (`TASK.patch`, apply with `patch -p1` from the repo root)
- `app/cims/foundation/service.py`: skips compatibility-blocked routes, accepts `exclude`.
- `app/db/models/cims_foundation.py`: registers the new models.
- Tests: migration head 0035, table and grant lists.

## Test report
Run in Termux (Python 3.13) on the GitHub main checkout, which stops at Prompt 1 (migration 0033).
`shared_types/failures.py` was stubbed and 0035 was pointed at 0033 for the run only.
- pytest: compat, foundation, migrations, service-role grants (PostgreSQL): 54 passed.
- Earlier SQLite run including migration user-data: 59 passed, 2 skipped (PostgreSQL only).
- `ruff check` (new code) passed; `mypy app/cims`: no issues in 28 files.
- Not run: full suite, anything on top of Prompt 2 (migration 0034), Supabase, real providers.

## Manual setup
Apply migration 0035 after 0034. No new env variables or dependencies.
