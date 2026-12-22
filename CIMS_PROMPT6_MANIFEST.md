# CIMS Prompt 6/8 manifest

Base: the supplied Callisto-echo.zip. This is a review package; nothing was applied to your repository.

## Apply
1. Rename `backend/app/cims/capabilities ` (trailing space) to `capabilities`. The empty
   `capabilities` folder beside it must be removed first. This problem is in the supplied ZIP.
2. Extract this ZIP over the repository root (adds new files only).
3. `git apply patches/CIMS_PROMPT6_changes.patch`
4. `cd backend && alembic upgrade head` (0037 -> 0038)

## New files
| File | Why |
|---|---|
| backend/app/cims/metadata/__init__.py | package |
| backend/app/cims/metadata/models.py | typed CM12 permission, CM13 sandbox, CM14 residency; unknown by default |
| backend/app/cims/metadata/store.py | AASF-gated writes on the existing registry; browser policy |
| backend/app/cims/notifications/__init__.py | package |
| backend/app/cims/notifications/contract.py | normalized dispatch request and result |
| backend/app/cims/notifications/fcm.py | FCM HTTP v1 transport, payload checks, service-account token |
| backend/app/cims/notifications/dispatcher.py | FCM over shared routing, credentials, quota, errors, usage, health |
| backend/app/db/models/cims_provider_metadata.py | metadata history table model |
| backend/migrations/versions/20261222_0038_cims_provider_metadata.py | history table; service_account credential type |
| backend/tests/test_cims_notifications_metadata.py | acceptance and failure-path tests |
| docs/cims/NOTIFICATIONS_AND_PROVIDER_METADATA.md | ownership, setup, limits |

## Changed files (in the patch)
| File | Why |
|---|---|
| backend/.env.example | three CIMS_FCM_* variables, disabled by default |
| app/cims/auth/{manager,models,store}.py | service_account platform credential |
| app/cims/foundation/ports.py | BrowserPolicyPort |
| app/cims/foundation/gateway.py, aasf_bridge.py | Browser calls refused without a permitting policy |
| app/cims/foundation/service.py | route `allowed` also needs a reviewed CM12 record |
| app/db/models/__init__.py | register the new model |
| tests/test_cims_foundation_wiring.py | supplies the CM12 record the browser test now needs |
| tests/test_migrations.py, test_migration_user_data.py, test_service_role_grants.py | head 0038, new table |

(Paths under app/ and tests/ are relative to backend/.)

## Test report (Termux, Python 3.13, PostgreSQL 18.2, 22 Dec 2026)
- pytest, SQLite: all tests/test_cims_*.py, test_migrations.py, test_migration_user_data.py,
  test_service_role_grants.py: 197 passed, 4 skipped (PostgreSQL-only)
- PostgreSQL: test_service_role_grants.py + test_cims_rate_limit.py: 16 passed
- PostgreSQL (Supabase stubs): upgrade head, downgrade 0037, upgrade head: passed
- After adding one FCM error code: test_cims_notifications_metadata.py: 21 passed
- ruff check and format check: passed. mypy app/cims: no issues (64 files)
- Tests ran with the capabilities folder correctly named.
- Not run: full backend suite, frontend, any real FCM call.

## Blockers and manual setup
- FCM sends stay denied until AASF provides a side-effect authorization port.
- No app startup wiring or HTTP endpoint constructs these classes.
- FCM needs: provider/route registration, legal review and activation gates, real quota,
  service-account credential, CIMS_FCM_* variables. See the doc.
- APNs, email and Slack/PagerDuty adapters are not implemented (not MVP).
