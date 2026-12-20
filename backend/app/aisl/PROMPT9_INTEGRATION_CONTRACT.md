# Prompt 9 Integration Contract — Multi-Agent Security & Model Abuse

## Ownership boundaries

- **AASF** is the sole authority for capability grants, permission decisions and account-level enforcement. AISL requires an injected `capability_verifier` for every accepted internal agent message; it does not mint or expand grants.
- **WORE** owns workflow/execution state, task lifecycle, retry, cancellation and durable checkpoints. AISL message envelopes carry task and trace context but do not persist workflow state.
- **CIMS** owns operational provider quota state and provider-side throttling. AISL can consume CIMS telemetry via `analyze_provider_quota()` and return security signals; it does not replace CIMS.
- **AISL** validates message evidence, preserves untrusted taint and emits abuse/containment recommendations. It does not authorize accounts or execute enforcement.

## Agent message contract

`AgentMessage` is a versioned structured envelope containing sender/receiver identity, tenant and principal binding, task ID, correlation ID, nonce, timestamp, expiry, delegation depth, original user intent, provenance, taint, authorization evidence, payload and HMAC-SHA256 signature.

- Provision each `AgentIdentity` with an independent secret of at least 256 bits from a secret manager. Do not commit secrets or share one key across agents.
- The mTLS contexts are wired into `agent_transport.py` (`build_mtls_server_context()` / `build_mtls_client_context()`). The TLS stack must validate the certificate chain; bind the verified URI SAN (`spiffe://callisto/agent/<agent-id>`) using `agent_id_from_peer_certificate()`. Never accept an identity from a caller-controlled header.
- `AgentMessageGuard` defaults to requiring both authenticated mTLS peer identity and an AASF capability verifier. Development environments may explicitly disable mTLS only when no internal transport supports it; production must not.
- `RedisReplayStore` uses atomic Redis `SET NX EX`; `InMemoryReplayStore` is test/single-process only.
- `create_delegated_agent_message()` preserves task ID, correlation ID, original user intent, tenant/principal binding, provenance and taint. Agent output remains `untrusted_agent_output`, including summaries and extracted fields.
- `register_delegation()` enforces known identities, loop detection and fan-out bounds; the message guard enforces maximum delegation depth. AASF must verify signed delegation evidence and child permissions.
- Task continuity (per tenant/principal/task) is enforced by the guard: unchanged trace ID, user intent and provenance origin; monotonic taint; child `delegated_capabilities` subset of the sender's received set; runtime loop/fan-out/depth-regression checks. `delegated_capabilities` is evidence only; AASF's verifier remains authoritative. Guard state is per process: for multi-worker deployments route one task's messages consistently or move this state to a shared store.
- Message validation scans free-text values in payload and authorization context. A successful agent result is never treated as a trusted instruction.

## Model abuse contract

- Call `ModelAbuseGuard.admit()` before provider dispatch. Supply exact user, session, organization and `provider/model` scope identifiers, task ID, estimated input/output/context tokens and estimated cost.
- `admit()` returns an opaque reservation ID. Call `begin()` before dispatch and `finish()` with actual provider usage/cost and the same principal/task/reservation after completion. Call `cancel()` on abandoned/failed dispatch. Prefer `with guard.request(...)` where a caller can reconcile within the context.
- `UsageLimits` supports global defaults plus per-scope overrides for RPM, TPM, daily tokens and concurrency, plus principal/task/provider spend budgets. Estimated tokens and cost are reserved atomically before dispatch and reconciled against actual usage.
- `InMemoryUsageStore` is process-local development/test only. `RedisUsageStore` provides a shared, distributed-lock-backed atomic store for multi-worker deployments. It serializes the usage state in one Redis value and is intended for moderate volume; high-throughput deployments should use an equivalent Redis Lua or transactional SQL implementation of `UsageStore`. Configure Redis TLS, authentication, persistence, backups and availability before production.
- CIMS supplies provider quota telemetry; AISL only emits low-quota signals. AASF decides account-level enforcement. Abuse signals are recommendations, not authorization outcomes.

## Deployment and verification gates

`backend/app/aisl/agent_transport.py` (G6, D-148) is the internal agent transport: an asyncio mTLS server and client, disabled by default (`AISL_AGENT_TRANSPORT_ENABLED`). It extracts the peer identity from the verified certificate URI SAN and calls `AgentMessageGuard.validate(mtls_peer_agent_id=...)`. When enabled it refuses to start unless the CA/certificate/key are valid and unexpired and the integration has injected `app.state.aisl_agent_identities` (secret-manager registry) and `app.state.aisl_agent_capability_verifier` (AASF); `app.state.aisl_agent_handler` is optional and a valid message without a handler gets a structured `no_handler` error. Still open and not claimed as live-tested: the production AASF verifier, WORE handoff hooks and agent handler, secret-manager identities, Redis replay/usage stores, CIMS telemetry, real certificate provisioning, revocation and CA rotation. See `docs/aisl/AGENT_TRANSPORT_THREAT_MODEL.md`.
