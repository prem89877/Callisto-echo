# Prompt 5 — AI Output Validation & Tool Call Security

## Implementation status

Prompt 5 code-level requirements are implemented in this delivery. The implementation is fail-closed at the AISL/AASF/CIMS boundaries. No real external provider was invoked during development or testing.

### Component 5 — AI output validation

- Strict Pydantic structured-output models (`extra="forbid"`, strict types) and JSON Schema exposure.
- JSON parsing, field/type/range checks, optional business-rule and policy callbacks, and required grounding-verifier enforcement.
- Deterministic HTML/Markdown allowlist sanitization; strips active HTML tags/attributes and rejects active embeds, remote images, CSS resource loads, unsafe URL schemes and non-allowlisted links when a domain policy is supplied.
- Mandatory sensitive-data scan. Scanner exceptions/UNKNOWN results fail closed. Both original and post-sanitization representations are scanned.
- Prompt/developer/system-policy leakage checks, unauthorized structured tool-proposal checks, generated-code/package allowlists and dynamic-code-execution checks.
- Bounded retries (1–3 attempts). Generator exceptions are bounded; fallback content is parsed, schema-validated, scanned, sanitized and policy-checked before it can be returned.
- `AISLChatGate.validate_structured_response()` connects the Prompt 5 validator to the existing Prompt 3 `OutputPolicyGuard`; missing or blocking output guard fails closed.
- Deterministic failures cannot be overridden by an LLM classifier.

### Component 6 — tool-call security

- AISL `ToolRegistry` exposes tool ID/name/version/description, strict JSON Schema, operations, required permissions, risk, CIMS reference, credential requirement and execution constraints. It contains no credential-value field.
- Tool arguments are strictly parsed; semantic/business validators fail closed; paths are canonicalized and constrained to configured roots; unsafe SQL/shell operations and injection patterns are rejected.
- Nested URLs are checked for HTTPS, credentials, IP literals, ports, domain allowlists and DNS answers. Every resolved address must be globally routable. The resolved IPs are passed to CIMS for socket pinning.
- A CIMS-owned provider registry/executor now resolves `cims:` provider references, checks provider operations, operation-specific least-privilege scopes and credential-handle requirements, and passes scoped secret-handle references (never secret values) to provider adapters.
- CIMS has a redirect validator for every redirect hop. URL-capable providers must declare pinned-egress and redirect-validation support, receive the redirect validator and revalidate every redirect before reconnecting. TLS SNI must remain the original validated hostname while the socket connects to the pinned IP.
- AASF remains the only authorization authority. Required permissions, actor, run/step, operation, target and exact normalized parameters are checked. AASF independently elevates risk from tool metadata and AISL risk signals; high/critical actions require valid human approval. One-time approval is consumed through the injected AASF approval store before execution.
- Production mode (explicit or `APP_ENV=production`) refuses process-local rate/idempotency state and refuses non-CIMS executors. The SQLAlchemy store uses atomic database uniqueness/upserts for shared idempotency, rate and weighted budget windows. Only hashes, counters and timestamps are persisted; raw prompts, arguments and credentials are not stored.
- Timeouts, result-size caps, rate/budget limits, idempotency, optional external-state verification and safe result sanitization are enforced.
- Non-browser results re-enter AISL ingress. Browser results must carry a CIMS-issued NEIA source reference, pass NEIA raw-page and compact-IR inspection, and return only compact IR marked `UNTRUSTED_DATA` / `DATA_ONLY`; raw browser payload is never returned to the planner. Taint labels, source IDs, transformation history and content digests are returned as metadata.

## Review fixes applied on top of the delivered Prompt 5 code

1. **Idempotency key no longer burned by denied calls.** Reservation moved to after AASF PERMIT + rate/budget checks (still before approval consumption and execution). A call refused for missing/denied authorization, rate limit or budget can be retried with the same key. If approval consumption fails, the reservation is released (`release_idempotency`, added to the SQLAlchemy store; fails closed if release errors).
2. **Unsafe-scheme detection false positives fixed.** New shared `has_unsafe_url_scheme()` (output_validation) replaces the loose `data|file:` regex that flagged prose like "Metadata: ok". It still blocks `javascript:`, `vbscript:`, `data:<mime>`, `file:/`, `ftp://`, `gopher://` including tab/newline/zero-width obfuscation. Used by output validation, tool-argument validation and tool-result sanitizing.
3. **Alembic migration added** (`0011_aisl_tool_execution_state`, RLS forced on PostgreSQL) so the table is created by normal migrations, not only the manual SQL file. `test_migrations.py` head updated to `0011`; ORM model kept in sync (expiry index).
4. New tests: denied-call-does-not-burn-key, scheme detector true/false positives.

## Deployment / integration steps still required

These are environment integrations, not missing AISL control logic:

1. Run `alembic upgrade head` (applies migration 0011; `docs/sql/prompt5_tool_execution_state.sql` is the equivalent manual SQL) before enabling production tool execution.
2. Construct `SQLAlchemyToolExecutionStore` with the app's async SQLAlchemy session factory and pass it to `ToolGateway`.
3. Register each actual provider adapter in `CIMSProviderRegistry`. Each adapter must resolve its `cims-secret:` handle inside CIMS, use provider-safe APIs/parameterized queries, pin outbound sockets to supplied IPs, preserve TLS hostname validation, and call the supplied `CIMSRedirectValidator` for every redirect. No concrete vendor adapter/credentials were present in the supplied project archive, so none are fabricated here.
4. Inject the real AASF approval-store `consume` implementation as `approval_consumer`. High/critical execution fails closed without it.
5. Inject the real NEIA capture adapter for browser tools. The repository contains the NEIA contract/adapter but not the live NEIA capture service. Browser tools fail closed until it is supplied.
6. Supply a factual grounding verifier for output schemas that set `require_grounding=True`.
7. External writes must configure `requires_external_state_verification=True` and provide the provider-side verifier.

Production wiring shape (use the application's existing session factory and AASF approval store):

```python
store = SQLAlchemyToolExecutionStore(async_session_factory)
cims_executor = CIMSExecutor(cims_provider_registry,
                              redirect_validator=CIMSRedirectValidator())
gateway = ToolGateway(
    registry=aisl_tool_registry,
    ingress=aisl_ingress,
    executor=cims_executor,
    execution_store=store,
    approval_consumer=aasf_approval_store,
    neia_adapter=neia_adapter,
    neia_capture=neia_capture,
    production_mode=True,
)
```

## Verification performed

- Prompt 5-specific tests: **81 passed**.
- Wider AISL/AASF regression selection: **211 passed**, with 4 unrelated database-backed Prompt 7 tests deselected because `aiosqlite` is not installed in this execution environment (it is listed in `requirements-dev.txt`).
- Python compile check: passed.
- SQLAlchemy model DDL creation and PostgreSQL atomic UPSERT compilation: passed.
- No live network/provider calls were made.

The supplied base archive is missing the Prompt 3 policy files `jailbreak_v1.toml` and `jailbreak_signatures_v1.toml`; therefore the normal root `tests/conftest.py` / full backend suite could not be bootstrapped here. The focused test run temporarily bypassed that app-startup conftest and restored it unchanged. Ruff/mypy executables were unavailable in this environment.

## Dependency included

`backend/app/aisl/sensitive_data.py` is included because the supplied base archive did not contain it, while Prompt 5 output validation imports the Prompt 4 sensitive-data detector. Without this dependency the Prompt 5 module fails at import time.

## Note on this verification pass

The review environment had no network, so `pydantic`/`pytest` could not be installed and the test suite could not be executed here. Performed instead: full-project `compileall`, internal-import resolution check, line-by-line review of Prompt 5 modules, and a standalone check of the new scheme helper. **Run `pytest backend/tests` locally before merging.**

Known gap from earlier prompts (not Prompt 5): `app/aisl/sensitive_data.py::generic_notification_copy` lazily imports `app.aisl.notification_dlp`, which is absent from the supplied project archive. Prompt 5 code does not call it, but add that module from your Prompt 4 delivery.
