# Changelog

## Problem 2, Prompt 7 follow-up — approved items
- Alembic 0027 `umcs_idempotency_claims` and `UMCSDuplicatePaymentGuard`. Not applied to any database; BBPS stays inactive.
- Added timeout settings. New wiring: AISL inspection in `POST /aasf/decisions`. Conflicts and unwired values: `docs/p2_prompt7/TIMEOUTS.md`.
- Renamed `docs/verfication/` to `docs/verification/`. Fixed known ruff/mypy findings without behaviour change.
- ruff, mypy and pytest were not run for this change.

## Problem 2, Prompt 7 (Part 2)
- Added pure WORE state machine (`app/wore/`); there is no runtime.
- Removed the aasf/security/aisl/neia import cycle (`app/shared_types/`, detector moved to `app/security/`).
- Model context metadata moved to CIMS; UMCS takes a generic token budget. UMCS `RecoveryStatus` renamed to `ContextRecoveryStatus`.
- `Admission.status` returns `ProviderStatus`; IARE security events carry `run_id` when known.
- Added Part 2 documents under `docs/p2_prompt7/`. Migration and timeouts are proposals only.

## Problem 2, Prompt 7 (Part 1) — Contracts and architecture validation
- Added `backend/app/contracts/` (shared contracts, enum index, ownership matrix), not yet wired into callers.
- Added boundary conformance tests and `docs/p2_prompt7/ARCHITECTURE_VALIDATION.md` (findings F1-F9).

## Problem 2, Prompt 4 — Task intelligence, suggestions, multilingual input, injection defense
- Added `backend/app/iare/`, `backend/app/sre/`, `backend/app/language/` and `backend/app/task_records.py`.
- Original STT transcript is preserved; acceptance and confirmation are not AASF authorization.
- AISL detection is consumed, not duplicated. Stores, STT, WORE and API wiring are not included.

## Problem 2, Prompt 2 — Database/API verification and SWIRE
- Added `backend/app/verification/`: per-domain source authority, freshness, conflict handling and a CCTDE booking adapter.
- Added `backend/app/swire/`: lightweight search, ranking, targeted extraction, source attribution and NEIA retrieval contract.
- Added `SourceType.OFFICIAL_WEB` to CCTDE; added tests and `docs/verification/`. No provider, search or portal adapter is included.

## Problem 2, Prompt 1 — CCTDE
- Added `backend/app/cctde/`: strict LLM output validation, provenance grounding, missing-information handling, task decomposition, booking validation and claim checks.
- Reuses AASF flow lists and risk catalogue; UMCS, AISL, CIMS, WORE and booking providers are ports only.
- Added `types/cctde.ts`, `docs/cctde/` and `backend/tests/test_cctde.py`.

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
