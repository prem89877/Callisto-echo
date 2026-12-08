# Prompt 4 — AASF implementation report

## Architecture

AASF is the single PDP. `app/aasf/pdp.py` evaluates verified identity, ownership, user
instruction/scope, WORE run/step, action, target, exact parameters, AISL evidence, session
status, intent state, risk and approval. LLM output is never accepted as approval evidence.

## Policy and risk engine

Canonical decision states: PERMIT, REJECT, REQUIRE_AUTHENTICATION,
REQUIRE_HUMAN_APPROVAL, REQUIRE_CLARIFICATION, REQUIRE_USER_INTERVENTION. Unknown actions
are CRITICAL and unknown flow/action pairs require human approval. Risk assessments return
factors, A9 side effects and recovery options.

## Approval and persistence

Human approvals are persisted with owner, run, step, action, target, parameter fingerprint,
issue time, expiry and revocation timestamp. Approval TTL is capped at 15 minutes. Action
intent/decision records are persisted in `aasf_action_intents`; PostgreSQL RLS scopes all three
new tables to the authenticated owner. Migration `20261207_0003_aasf_authorization` adds them.

## Integration contracts

AISL provider supplies security signals. Session status is read from the user's browser
profile; unknown/non-active states fail closed. The AASF execution gateway evaluates the
policy and calls a WORE executor only for PERMIT. The HTTP decision endpoint does not execute.

## Five flows

Returns/refunds/claims, autonomous cancellation, travel, grocery and government/utility flow
boundaries are represented in `flows.py`; high-impact and unknown actions require approval.

## API contracts

`POST /api/v1/aasf/grants` records an authenticated user's task/run/step/target/action/parameter scope.
`POST /api/v1/aasf/approvals` records an authenticated user's exact-parameter approval.
`POST /api/v1/aasf/decisions` returns the policy decision and side-effect metadata. All three use
verified Supabase identity and user-scoped DB sessions; grant and approval creation require AAL2. Decision requests reject extra fields,
including forged user IDs or approval objects.

## Review fixes applied (post-delivery audit)

1. Gateway async tests used `@pytest.mark.asyncio`, but `pytest-asyncio` is not a project dependency, so they would not run. They now use `asyncio.run` like the rest of the suite.
2. `test_migration_user_data` required the schema at `head` to equal `USER_OWNED_TABLES`; migration 0003 adds three AASF tables, so the test now expects them explicitly.
3. Session enforcement no longer blocks public/no-account actions (`public_search`, `policy_retrieval`, `summary`, `budget_check`, `due_date_detection`, `item_validation`) when no browser profile exists. Account/sensitive actions still need `ACTIVE`.
4. `parameters_changed` compared the whole request to one grant-level dict, so any multi-action grant (search + booking) or empty grant flagged every call as changed. A grant now pins only the critical parameters it lists (`critical_parameters_changed`); missing or different pinned values force re-authorization. High-impact actions stay bound to exact-parameter approval fingerprints.
5. Action names are normalised (strip/lower) inside the PDP, so casing cannot dodge flow/approval sets.
6. The gateway returns a PDP decision (not a raw UUID error) when identity/run/step/target is missing.
7. `record_decision` no longer overwrites an intent that is EXECUTING/COMPLETED/UNKNOWN_OUTCOME/terminal.
8. Session lookup now matches parent domains and prefers an `active` profile when several devices exist.
9. Migration 0003: grants and approvals are evidence, so `authenticated` gets SELECT/INSERT only (no UPDATE policy).

## Test status

Executed here with a minimal pytest shim (pytest, pydantic, SQLAlchemy, Alembic, FastAPI are not installable offline): 25 PDP/gateway tests PASS, 0 FAIL. Not executed here: `test_aasf_integrations::test_public_decision_contract_*` (needs pydantic), migration/SQLite tests, endpoints, RLS tests. Run `pytest` in `backend/` with dev requirements before merging.

## Remaining security gaps / deployment gates

- No AISL service or WORE worker in this repository; deployments must wire trusted providers (`app.state.aasf_aisl_provider`) and forbid executor paths that bypass `AASFExecutionGateway`.
- The `authenticated` DB role can still INSERT grants/approvals directly (AAL2 is enforced at the API, not in RLS because `attach_user_context` carries no `aal` claim). `aasf_action_intents` stays user-writable for the ledger. Move writes to a dedicated service role or add an `aal` claim + RLS check.
- No grant/approval revocation endpoint yet (`revoked_at` exists; UPDATE is deliberately not granted).
- Standing approvals remain disabled in the API.
- BrowserProfile status is a minimal session-health adapter, not the full `services/session_health` monitor.
- Concurrency/crash recovery of `claim_execution` and RLS behaviour need live PostgreSQL tests (`TEST_POSTGRES_URL`).
