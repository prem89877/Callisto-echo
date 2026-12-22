# CIMS Prompt 5/8 manifest

Apply: copy the new files into the repo, then from the repo root
`git apply patches/CIMS_PROMPT5_changes.patch`. Then `alembic upgrade head` (0036 -> 0037).

## New
- backend/app/cims/capabilities/: CM4 capability registry
- backend/app/cims/llm/: LLM Model Registry (separate) and CM3 gateway
- backend/app/cims/google/: CM5 gateway and CM12 Drive evidence references
- backend/app/cims/module_ports.py: IARE, AISL, WORE, TOME/SREM contracts
- backend/app/db/models/cims_registry.py, migrations/versions/20261222_0037_cims_registries.py
- backend/tests/test_cims_registries_gateways.py
- docs/cims/REGISTRIES_AND_GATEWAYS.md (setup and limits)

## Patched
- app/db/models/__init__.py: register the new models
- tests/test_migrations.py, test_migration_user_data.py, test_service_role_grants.py: head 0037

## Test report (Linux, Python 3.12, PostgreSQL 16 + pgvector, 22 Dec 2026)
- pytest tests/test_cims_*.py test_migration*.py test_service_role_grants.py (SQLite):
  176 passed, 4 skipped (PostgreSQL-only)
- tests/test_service_role_grants.py on PostgreSQL: 2 passed
- tests/test_cims_rate_limit.py on PostgreSQL: 14 passed
- ruff check: passed. ruff format: new files clean; 1 older UMCS test file is unformatted
- mypy app: 1 error in app/cims/usage/ledger.py:394, present before this change
- Full backend suite: not run; CI should run it

## Blockers / manual setup
No LLM or Google provider is configured; see the doc.
