# CIMS Prompt 4/8 manifest

Apply: copy `backend/` new files into the repo, then from the repo root
`git apply patches/*.patch` (or `patch -p1 < patches/<file>`).

## New
- app/cims/webhooks/ (__init__, verifiers, gateway, dispatch): CM9
- app/cims/usage/ (__init__, ledger, reports): CM10
- app/cims/redaction.py, app/cims/db_util.py: shared helpers
- app/db/models/cims_webhooks_usage.py, migrations/versions/20261222_0036_*.py
- tests/test_cims_webhooks.py, tests/test_cims_usage_ledger.py, tests/fixtures/webhooks/
- docs/cims/WEBHOOKS_AND_USAGE_LEDGER.md (setup and limits)

## Patched
- app/api/v1/endpoints/webhooks.py: central route
- app/db/models/__init__.py: register models
- tests/test_migrations.py, test_migration_user_data.py, test_service_role_grants.py: head 0036

## Test report (Termux, Python 3.13, 22 Dec 2026)
- pytest tests/test_migration*.py tests/test_*cims*.py tests/test_*webhook*.py
  tests/test_service_role_grants.py: 198 passed, 8 skipped (need PostgreSQL)
- tests/test_service_role_grants.py on a throw-away local PostgreSQL: 2 passed
- 12 gateway/ledger tests re-run on that PostgreSQL: all passed
- ruff check: passed. mypy: no issues in 313 files
- Full suite: NOT completed (too slow on the device); GitHub CI should run it
