# CIMS foundation delta

Base: the supplied Callisto-echo.zip. Extract over the repository root; files are complete.

## Changed existing files
- backend/app/db/models/__init__.py: registers CIMS models.
- backend/tests/test_migrations.py: expected head 0032 -> 0033.
- backend/tests/test_migration_user_data.py: lists the five CIMS tables.
- backend/tests/test_service_role_grants.py: REVIEW: approves service_role grants for the five CIMS tables.
- backend/tests/test_aisl_provenance_store_postgres.py: the 0032 round-trip test now targets 0032, not head.

## New files
- backend/app/cims/foundation/ (__init__, domain, gateway, ports, registry, routing, service, rate_limit, aasf_bridge)
- backend/tests/test_cims_foundation_wiring.py
- backend/app/db/models/cims_foundation.py
- backend/migrations/versions/20261221_0033_cims_foundation.py
- backend/tests/test_cims_foundation_routing.py
- docs/cims/CIMS_FOUNDATION.md

## Gaps closed on top of the supplied diffs
- Side-effect route switch is now blocked without reconciliation (was only a reason code).
- Missing rate-limit manager now fails closed.
- Registry write methods, onboarding activation, status audit, decision persistence service.
- ORM constraints now match the migration; routes need a registered operation.
- Secret-named metadata keys rejected; decisions carry subject_id.
- NEIA/BREM/WORE/AASF ports; adapter errors normalized (failed/uncertain).
- RLS migration follows the 0032 pattern (service_role policy, conditional revokes).

## Second round
- Database rate limiter and table cims_rate_limits (added inside migration 0033). If an
  earlier 0033 was already applied to a database, downgrade it to 0032 before upgrading.
- AASF bridge to the existing gateway. Browser routes now need a BREM runtime port.
- WORE, NEIA and BREM remain unimplemented.
