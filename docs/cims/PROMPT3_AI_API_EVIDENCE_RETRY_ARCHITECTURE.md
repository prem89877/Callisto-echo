# Callisto Echo — Problem 2, Prompt 3/7
## AI API, deterministic algorithms and evidence classification

**Status:** Prompt 3 implementation package. **Provider selection:** Gemini Free API is an MVP test option only; no production provider/model is selected.

## 1. Responsibility boundary

### LLM responsibilities
Natural-language understanding, intent interpretation, contextual reasoning, entity/document interpretation, semantic comparison, ambiguity detection, structured task proposals and explanations. Model output is an untrusted proposal: application validators must parse, ground and constrain it.

### Deterministic application responsibilities
Money and amount arithmetic/comparison; date arithmetic; formally specified eligibility; schema and identifier validation; permissions; state transitions; idempotency; retry limits; evidence classification; critical-action enforcement; and all final authorization/approval decisions. A model cannot authorize, execute or mark a side effect complete.

Simple arithmetic, exact lookups and rule evaluation should not incur an LLM call. Financial and other critical values are computed or verified by deterministic code against authoritative records.

## 2. CIMS provider gateway

`backend/app/cims/ai_gateway.py` defines the normalized request/response and metadata contracts, provider adapter protocol, operational model registry/router and `CIMSModelGateway`.

- Provider-specific HTTP/API payloads, authentication headers, response parsing and provider error translation belong exclusively in `ProviderAdapter` implementations.
- CIMS owns credentials through `CredentialResolver`, provider/model availability, capability records, operational routing, rate limits, timeout/retry policy, outage status, usage/cost telemetry and provider switching.
- Gateway metadata records provider, model, latency, usage, estimated cost (only where rates and token counts are supplied), request/task ID and error code.
- The gateway asks AISL for model-use approval before provider dispatch. It does not interpret security policy itself.
- No built-in paid provider integration is added. A Gemini adapter can be supplied for MVP testing without changing consumers.
- A provider switch changes adapter/configuration, not CCTDE, UMCS, or orchestration contracts.

Each attempt is bounded by timeouts for AISL policy, credentials, provider status and the adapter. Dependency errors fail closed with fixed messages. Success and failure are both sent to `UsageSink`. Structured output is checked against a fail-closed JSON Schema subset (`type`, `properties`, `required`, `additionalProperties`, `items`, `enum`); only `finish_reason=stop` is accepted. `ProviderStatusPort` covers outage and rate limits; the in-memory class is single-process only.

## 3. Routing

Hard filters: task-class minimum capabilities, requested capabilities, context (estimated input + output), output limit, JSON schema, privacy tier (`local_only` requires `LOCAL_INFERENCE`), latency, reliability, cost ceiling and, for critical tasks, `critical_approved`. Unknown metrics fail a hard requirement. Ordering among eligible models: declared latency, then declared cost. The token estimate is a heuristic (2 UTF-8 bytes per token), not a tokenizer.

## 4. Ownership interfaces

| Owner | Owns | Must not own |
|---|---|---|
| CIMS | Operational provider/model registry, adapters, credentials, routing, quotas, timeouts, retry transport, usage/cost and availability | AISL security policy |
| IARE / task requirements | Declare task complexity and required capabilities; call CIMS gateway | Provider credentials, direct provider API clients or separate provider registry |
| UMCS | Memory lifecycle, retrieval, context assembly and context budget | LLM provider integration or permanent Gemini coupling |
| AISL | Security model-use policy, provider/model allow/deny constraints, privacy requirements and approval signals | Operational availability/quota/latency registry or credential management |
| AASF | Sole final policy decision/authorization and mandatory human approval | Model confidence as authorization |

**Registry boundary:** CIMS operational registry answers “what provider/model is configured, reachable, enabled, capable and within operational limits?” AISL security registry answers “is this provider/model/version/data handling acceptable for this task and privacy tier under current security policy?” AISL returns a policy decision to CIMS; it does not copy CIMS's availability, quotas or credentials. CIMS fails closed if AISL denies or is unavailable.

**IARE status:** No IARE package existed in the supplied archive. The gateway contract is exposed for a future IARE consumer; no fictitious IARE runtime was added. CCTDE's existing `LLMPort` remains the consumer seam and can be adapted to CIMS without changing CCTDE planning semantics.

## 5. Evidence classification (MVP)

Exactly four categories. `VERIFIED`: fresh, complete, verified authoritative support (or configured non-authoritative mode) with no official disagreement. `CONFLICT`: any fresh AUTHORITATIVE/TRUSTED items disagree, even if unverified or incomplete; UNTRUSTED disagreement also conflicts for consequential checks. `PARTIALLY_VERIFIED`: usable but insufficient support. `UNVERIFIED`: nothing usable. With `domain=`, freshness limits and legal older states come from `app.verification.authority`; `from_verification_outcome` maps that engine's results. Without a domain the default window is 24 h (60 s if consequential). Clock-skew tolerance is 5 s. No numeric confidence; evidence never grants permission.

## 6. Future calibration

A future version may collect labeled outcomes and evaluate evidence-signal weighting, source reliability, independent-source agreement, entity matching, completeness, retrieval relevance, freshness, calibration error and reliability diagrams. Numeric confidence must remain optional, versioned, empirically evaluated and clearly distinguished from probability until calibrated. It never replaces AASF authorization or human approval. No calibration dataset, benchmark or result is claimed here.

## 7. Retry and idempotency

States: `NOT_ATTEMPTED -> IN_PROGRESS -> COMPLETED | RETRYABLE_FAILURE | TERMINAL_FAILURE | UNCERTAIN`. The key binds `task_id` and `operation`. Only rate limit, timeout and unavailable are retryable. Backoff is exponential (cap 30 s); a longer provider `retry_after` is left for manual retry. Manual retry: call `complete_with_retry` again with the persisted `RETRYABLE_FAILURE` state after `retry_not_before`. Fallback re-runs routing and AISL approval under the same hard requirements.

Model inference has no side effect, so its timeout is retryable. Financial/external actions must use `mark_uncertain` and `reconcile` before any re-dispatch. A worker finding a stale `IN_PROGRESS` (crash or cancellation) must call `mark_uncertain`. The owning ledger must persist state with compare-and-set.

## 8. Contracts

- `ai_gateway.schema.json` (request), `ai_gateway_response`, `usage_metadata`, `gateway_error`, `model_requirements`, `retry_state`: internal contracts. Request limits are enforced in code.
- `evidence.schema.json`: categorical evidence assessment; there is no confidence number.
- AISL interface: `AISLRegistryModelUsePolicy` calls `require_security_validation(provider_id, model_id, model_version)`; `local_only` also requires a self-hosted record. Neither registry is copied.
- Python dataclasses/protocols in `ai_gateway.py`, `evidence.py`, and `retry.py` are runtime contracts.

## 9. Tests and acceptance

Tests cover normalized gateway response/usage/cost metadata, AISL denial, no critical downgrade, capability/context mismatch, adapter identity, request privacy/task alignment, hard latency requirements, unknown-cost routing, malformed usage metadata, all four evidence categories, stale/duplicate/malformed evidence, bounded retries, idempotency-key validation and completed-action replay prevention.

Acceptance requires:
1. No consumer imports a provider SDK or embeds provider-specific response parsing.
2. CIMS alone routes and dispatches; AISL only evaluates security policy.
3. UMCS remains provider-independent.
4. Model requirements that cannot be met fail closed.
5. Evidence output is one of the four categories and never a numeric probability.
6. Conflicting authoritative evidence is not arbitrarily resolved.
7. Retry count is bounded and completed side effects cannot be repeated through manual retry.
8. No model result bypasses AASF or human approval.

## 10. Completion status

See `CALLISTO_ECHO_PROMPT3_COMPLETION_REPORT.md`.
