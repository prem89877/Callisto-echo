# AISL Prompt 9 — Multi-Agent Security & Model Abuse Protection

## Implementation summary

### Component 11 — Multi-Agent Security

- Versioned, typed agent message envelope with unique agent ID, tenant/principal binding, task ID, trace correlation ID, original user intent, provenance, taint, authorization evidence, nonce, timestamp, expiry and HMAC-SHA256 signature.
- Independent agent secrets require 256-bit minimum entropy; message signatures use constant-time comparison.
- TLS 1.2+ mTLS client/server context builders and verified certificate URI-SAN identity extraction (`spiffe://callisto/agent/<agent-id>`).
- Sender/receiver allow-list checks, strict schema/context validation, clock skew and TTL bounds, replay prevention and prompt-injection scanning of free text in payload and authorization context.
- AASF capability verifier is required by default for every message. AISL rejects self-asserted permission expansion; AASF remains the sole permission authority.
- Delegation graph rejects unknown agents, cycles and excessive fan-out; message depth is bounded. Delegated-message helper preserves user intent, task/trace IDs, tenant/principal, provenance and untrusted taint.
- Per-task continuity (tenant, principal, task) enforced at runtime: trace ID, original user intent and provenance origin cannot change; taint can only grow (taint loss rejected); a child's `delegated_capabilities` must be a subset of what its sender received (permission escalation rejected, also at `create_delegated_agent_message`); runtime loop, self-delegation, per-task fan-out and depth-regression (depth reset to evade the cap) are rejected. Optional `require_registered_edges` enforces the registered delegation graph. State is bounded (TTL + max tasks) and committed atomically with nonce consumption.
- Injection scan normalizes Unicode (NFKC), strips zero-width/control characters and covers more patterns; AISL's richer detector can still be injected via `injection_scanner`.
- `RedisReplayStore` provides shared atomic nonce consumption; in-memory replay storage remains test-only.

### Component 12 — Model Abuse & Usage Protection

- Hierarchical token buckets for RPM and TPM across user, session, organization and provider/model scopes, with per-scope overrides.
- Atomic admission reserves request/token capacity, daily token quota and estimated spend before dispatch; failed later-dimension checks do not partially consume earlier buckets.
- Concurrency leases are checked across all scopes. Actual usage reconciles estimates and releases concurrency; cancellation releases reservations.
- Input/output/context caps, principal spend limit, per-task budget and optional provider/model spend ceilings.
- `RedisUsageStore` provides a shared atomic distributed-lock-backed store for multiple workers. `InMemoryUsageStore` is process-local only.
- Fixed query normalization (`\W+` regex was double-escaped, so punctuation variants were counted as distinct queries). Added `resource_abuse` (near-cap input sizes), `unauthorized_api_usage` signals and regex-based extraction detection on normalized text.
- Abuse signals cover request bursts, low query diversity, high-diversity scraping patterns, model extraction phrases, periodic automation, abnormal account/session behavior and low provider quota telemetry from CIMS.
- AISL emits signals/recommendations only. AASF owns account-level enforcement; CIMS owns provider quotas. Watermarking, honeypots and output perturbation are not represented as guaranteed protections.

## Modified/new files

- `backend/app/aisl/agent_security.py`
- `backend/app/aisl/model_abuse.py`
- `backend/app/aisl/redis_usage_store.py`
- `backend/app/aisl/runtime.py`
- `backend/app/aisl/__init__.py`
- `backend/app/aisl/PROMPT9_INTEGRATION_CONTRACT.md`
- `backend/tests/test_aisl_prompt9_agent_security.py`
- `backend/tests/test_aisl_prompt9_model_abuse.py`
- `backend/tests/test_aisl_prompt9_hardening.py`
- `docs/aisl/PROMPT9_MULTI_AGENT_MODEL_ABUSE_REPORT.md`
- `docs/aisl/PROMPT9_MANUAL_CHECKLIST.md`
- `CALLISTO_ECHO_Manual_Steps_Checklist.md`
- `FILES-CHANGED-AISL-PROMPT9.txt` (renamed so it does not overwrite the older `FILES-CHANGED-PROMPT9.txt`)

## Security evidence

Focused Prompt 9 tests: **35 passed** (agent security, model abuse, hardening). Added coverage: permission escalation, taint loss, intent/provenance/trace tampering, runtime loops, per-task fan-out, depth regression, registered edges, Unicode-obfuscated injection, query normalization, extraction/resource/unauthorized-API signals. Previously covered signed messages, forged signatures, mTLS peer binding, expiry/TTL, replay, tenant/principal isolation, AASF verifier fail-closed behavior, delegation depth/fan-out/loop detection, injection scanning, taint/context preservation, Redis replay adapter, token buckets, hierarchical rate limits, no partial admission, concurrent admission, daily quota reservations/reconciliation, concurrency limits, estimated/actual spend budgets, provider spend caps, abuse signals and shared Redis usage-store behavior using a fake Redis client. Python compileall passed for AISL modules.

## Remaining limitations / integration gates

- mTLS contexts and certificate identity extraction are implemented, but no existing internal agent RPC transport is present to wire them automatically. Transport-level certificate provisioning, CA trust, rotation and deployment are pending.
- Production requires real Redis with TLS/authentication/persistence, and operational load/lease-expiry testing. The Redis usage adapter serializes a shared state document under a distributed lock; use a Lua/transactional SQL adapter for high throughput.
- Production AASF verifier, WORE workflow handoff, secret-manager credentials and CIMS quota telemetry must be injected by their owning services.
- No real provider, multi-region, production Redis, secret-manager or live mTLS integration was available in this environment. No production rollout is approved by this report.
- Full-suite pytest was not run here (no dependencies/network in the review sandbox); Prompt 9 tests were run isolated. The earlier-reported `sensitive_detector` mismatch could not be reproduced: `build_chat_gate` passes optional collaborators through `_supported()`, which drops kwargs `AISLChatGate.__init__` does not accept. Re-run full `pytest` in CI to confirm.
- Manual checks below are intentionally deferred until Prompt 14 is implemented and all AISL architecture components are assembled.
