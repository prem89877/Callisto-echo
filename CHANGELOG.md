# Changelog

## Prompt 4 — AASF authorization and risk engine
- Added AASF trusted integration contracts for AISL, Session Health, Action Intent Ledger and WORE execution gating.
- Added authenticated task grants, approval and decision API contracts; grants bind original instruction, action scope, flow, target and parameters; approvals are bound to exact parameters and expire.
- Added persistent approval and action-intent models plus PostgreSQL RLS migration.
- Added database-backed session/intent adapters and fail-closed handling for unavailable integrations.
- Enforced flow-specific human-approval boundaries in the PDP and prioritized untrusted-content intervention for sensitive actions.
- Added gateway integration tests and expanded the implementation/deployment-gap report.

## Prompt 4 — review fixes
- Tests: gateway tests run without pytest-asyncio; migration table-set test includes AASF tables; new tests for session scope, action normalisation, pinned parameters.
- PDP: normalised action names; public actions no longer need a browser session.
- Grants pin critical parameters only; gateway handles missing identity; ledger keeps terminal history; session lookup handles subdomains/multi-device; grants/approvals immutable for API role.
