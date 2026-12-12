# CALLISTO ECHO — AISL Prompt 6 Implementation Report

## Scope delivered

Component 7 is implemented as two distinct AISL-side responsibilities:

1. **Security Rule Evaluator** (`backend/app/aisl/policy_evaluator.py`) — deterministic, versioned AISL security-rule evaluation for inspection outcomes, findings/severity, prompt-injection/threat categories, taint, sensitivity and tool risk. It emits restrictions and evidence references only; it never issues permissions.
2. **Policy Enforcement Point (PEP) adapter** (`backend/app/aisl/policy_enforcement.py`) — checks request/context consistency, revalidates sensitive execution context, calls the trusted AASF execution gateway, and enforces monotonic AISL restrictions. It does not contain RBAC/ABAC/ownership/approval policy logic.

AASF remains the single and sole PDP. `AASFExecutionGatewayClient` intentionally requires the trusted AASF execution gateway, which loads persisted authorization context/grants. AISL does **not** call `app.aasf.pdp.authorize` directly because doing so would trust caller-supplied scopes and bypass the gateway's persisted grant checks.

## Interfaces

- `SecurityRuleInput` / `SecurityRuleResult`: AISL rule evaluation input/output.
- `AISLSecuritySignal`: versioned AISL-internal signal envelope (`aisl-security-signal-v1`) containing finding IDs, taint summary, risk signal, recommended restrictions and opaque evidence references.
- `AASFExecutionGatewayClient`: transport adapter to the trusted AASF gateway.
- `AISLPolicyEnforcementPoint.authorize_for_execution(...)`: returns an enforcement result; `permitted_for_execution` is only true after an AASF `PERMIT` and either an unrestricted AISL result or explicit satisfaction of AASF-owned restrictions.
- `SQLAlchemyAISLPolicyAuditSink`: persists HMAC-keyed context references and security metadata; no prompts, raw parameters or secrets are written.

## Monotonic restriction rules

- AASF denial, authentication requirement, clarification requirement or approval requirement is never overridden.
- AISL `BLOCK`, `QUARANTINE`, `UNKNOWN`, high-severity findings, or blocking threat categories stop execution.
- AISL `ALLOW_WITH_RESTRICTIONS` may still be sent to AASF. Only the explicitly AASF-owned obligations `require_aasf_fresh_authorization` and `require_human_approval_through_aasf` are satisfied by a fresh AASF `PERMIT`. Taint, DLP, sensitivity and other unsupported AISL restrictions remain blocked even if AASF returns `PERMIT`.
- Unknown AASF response shapes, AASF errors, unavailable audit persistence, and unavailable sensitive-context revalidation fail closed.
- AISL's short-lived cache stores only AISL rule results (maximum TTL 60 seconds and maximum 4,096 entries), keyed by policy version, user, resource, action, findings, taint, sensitivity, risk and provenance metadata hash. AASF decisions are never cached.

## Policy engine and change control

- Policy: `backend/app/aisl/policies/prompt6_security_rules_v1.toml`.
- Evaluation: Python deterministic rules; no OPA or Cedar introduced.
- Change process: update the Git-versioned TOML, increment `policy_version`, add regression tests, and submit through normal repository review before deployment. Runtime users cannot edit policy files. The audit table records the policy version used for each PEP evaluation.
- PostgreSQL/Supabase migration: `backend/migrations/versions/20261210_0012_aisl_policy_audit.py`.

## Modified/new files

- `backend/app/aisl/policy_evaluator.py` — new deterministic AISL rule evaluator and internal signal envelope.
- `backend/app/aisl/policy_enforcement.py` — new PEP, trusted AASF gateway client, fail-closed enforcement and SQLAlchemy audit sink.
- `backend/app/aisl/policies/prompt6_security_rules_v1.toml` — new versioned security policy.
- `backend/app/aisl/__init__.py` — exports Prompt 6 interfaces.
- `backend/app/aasf/integrations.py` — monotonically merges PEP security signals with the fresh AASF-gateway AISL scan.
- `backend/app/aasf/README.md` — documents the sole-PDP/PEP boundary and deferred runtime wiring.
- `backend/app/db/models/aisl_policy_audit.py` — new append-only audit model.
- `backend/app/db/models/__init__.py` — registers audit model.
- `backend/migrations/versions/20261210_0012_aisl_policy_audit.py` — new restricted-access audit table migration.
- `backend/tests/test_aisl_prompt6_policy_evaluator.py` — deterministic rules/cache tests.
- `backend/tests/test_aisl_prompt6_policy_enforcement.py` — PEP/AASF/monotonicity/context tests.
- `backend/tests/test_aasf_integrations.py` — PEP signal preservation and monotonic merge regressions.
- `docs/aisl/PROMPT6_POLICY_ENFORCEMENT_REPORT.md` — this report.
- `docs/aisl/PROMPT6_MANUAL_CHECKLIST.md` — manual checks deferred until Prompt 14.

## Shared Contracts dependencies not fabricated

The trusted AASF gateway merges incoming AISL PEP evidence with its own fresh AISL scan using a monotonic merge: boolean findings/taint/categories accumulate, risk and sensitivity never decrease, and conflicting provenance is discarded. The final Shared Contracts document was not present in the supplied project sources. The implementation therefore maps only fields already present in `AuthorizationRequest` and `SecuritySignals` (finding IDs/categories, taint labels, source provenance, data classification and risk). The versioned AISL-internal envelope retains recommended restrictions/evidence references/contract version without inventing fields in the AASF shared contract.

The PEP inputs `sensitivity` and `tool_risk` must come from trusted AISL classification and trusted tool-registry metadata, never directly from an LLM or user payload. The sensitive-context revalidation callback must be a trusted server-side provider. The current AASF `AuthorizationRequest` does not expose dedicated agent identity or delegated identity fields, and `AuthorizationDecision` does not expose a structured obligations collection. `ExecutionContext` captures agent/delegated identity for sensitive-context revalidation, but these are not passed as invented AASF fields. Final mapping must be reconciled against the authoritative Shared Contracts when supplied. The AASF gateway remains responsible for persisted identity/grant/ownership/approval checks.

## Review fixes applied on top of the delivered Prompt 6 code

1. **Migration chain fixed.** Delivered migration was `0013` revising a non-existent `0012`, which breaks `alembic upgrade head`. It is now `0012` revising `0011` (Prompt 5 tool-execution state). Postgres-only DDL (RLS, FORCE RLS, role grants) is guarded by a dialect check and role-existence checks so the SQLite test migration and non-Supabase databases do not fail. `test_migrations.py` head updated to `0012`.
2. **Monotonic restriction hole closed in the PEP.** The PEP used to overwrite `declared_tool_risk`, `aisl_risk_level` and `data_classification` with its own parameters, so a caller passing defaults (`LOW` / `UNKNOWN`) could lower a higher value already on the request. It now takes the highest of both; unrecognised values fail closed; a request-carried `CONFIDENTIAL+` classification can no longer be hidden by an `UNKNOWN` parameter. The evaluator sees the effective (highest) risk/sensitivity, not just the parameters.
3. **Sensitive execution never uses the AISL rule cache** (`use_cache=False`), matching "revalidate before sensitive execution".
4. **Audit-config crash fixed.** Context-mismatch path called `_finish()` before audit sink/HMAC key were validated and could raise `TypeError` on a missing key; configuration is now validated first and returns a clean deny.
5. **Audit sink no longer commits a caller's request session.** `SQLAlchemyAISLPolicyAuditSink` accepts an `async_sessionmaker` (own short transaction); a bare session is still accepted.
6. New tests for each of the above.

## Verification status

- Prompt 6 focused evaluator/PEP tests: **35 passed**; four additional AASF integration regressions passed (**39 Prompt 6 tests total**).
- Prompt 5 + AASF regression set: **152 passed** (includes the Prompt 6 tests).
- Python compilation: passed for the changed Python modules, model, migration and tests.
- The migration is included but is not applied to any live Supabase project.
- No remote/live AASF service, Supabase project, CIMS provider or NEIA service was called. Local AASF PDP/gateway code was exercised with mocked trusted providers.
- The full backend suite was not run: the supplied baseline is missing the Prompt 3 policy files `jailbreak_v1.toml` and `jailbreak_signatures_v1.toml`, which the application bootstrap expects. The focused/regression tests were run with the test bootstrap conftest temporarily bypassed and restored; this is not a claim that the full app boots.
- Manual deployment/integration checks are intentionally deferred until Prompt 14 has completed the full AISL architecture implementation; see the manual checklist.

## Note on this verification pass

The review environment had no network, so `pydantic`/`pytest` could not be installed and the suite was **not executed here**. Performed: full `compileall`, internal-import check, line-by-line review of the PEP/evaluator/migration, and standalone checks of the new helper functions. Run `pytest backend/tests` locally (and `alembic upgrade head` against a scratch database) before merging. Test counts quoted in the section above come from the original author's run, not this pass.
