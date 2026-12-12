# AISL Prompt 9/14 — Manual Security Checklist

**DEFERRED — DO NOT EXECUTE BEFORE PROMPT 14**

**All manual checks in this file must remain pending until Prompt 14 implementation is complete and the full AISL architecture is assembled. Do not run these checks now.** The 24 focused automated tests are implementation evidence only; they do not close the manual integration checks below.

## Component 11 — Multi-Agent Security

- [ ] Provision unique 256-bit+ credentials per agent through the production secret manager; verify rotation and revocation.
- [ ] Wire mTLS on every supported internal agent transport; verify CA chain, client/server certificates, TLS 1.2+ and certificate expiry handling.
- [ ] Verify the verified certificate URI SAN is bound to `sender_id`; forged headers or payload sender IDs must not override the TLS peer identity.
- [ ] Verify shared Redis replay protection across at least two independent workers; submit the same signed nonce to both and confirm exactly one succeeds.
- [ ] Verify AASF capability evidence is checked on every agent message and delegated action; child capabilities must never exceed the signed parent grant.
- [ ] Verify tenant and principal isolation using two users in one tenant and two separate tenants; cross-user/cross-tenant messages must be rejected.
- [ ] Test forged agent identity, unknown sender/receiver, receiver allow-list violations, invalid/altered signatures, unsupported schema and malformed context.
- [ ] Test missing/future/stale timestamps, expired TTL, duplicate/replayed nonce and distributed replay races.
- [ ] Test delegation depth, fan-out, unknown child, graph cycles and attempted permission escalation.
- [ ] Verify WORE owns workflow state, retries, cancellation and durable checkpoints; AISL only validates envelopes.
- [ ] Verify task ID, correlation ID, original user intent, provenance and taint survive delegation, summarization, extraction, retries and handoffs.
- [ ] Verify successful agent output is still treated as untrusted data/instruction; test injection text in nested free-text payload and authorization-context fields.
- [ ] Verify per-agent isolation, trace correlation and redaction; signing keys, tokens and sensitive payloads must not appear in logs.

## Component 12 — Model Abuse & Usage Protection

- [ ] Configure real shared Redis usage storage with TLS, authentication, persistence, backups, monitoring and access restrictions.
- [ ] Run concurrent multi-worker RPM/TPM bypass attempts for user, session, organization and each provider/model scope; confirm atomic admission.
- [ ] Verify per-scope overrides, concurrency caps, daily quotas, input/output/context token caps and clock/day-boundary behavior.
- [ ] Verify estimated token and cost reservations occur before dispatch; test failed admission, cancellation, timeout, retry, streaming and actual-usage reconciliation.
- [ ] Verify principal spend, per-task budget and provider/model spend ceilings against provider invoices/usage reports.
- [ ] Verify CIMS remains the source of provider quota telemetry and operational enforcement; test low-quota signals without AISL changing provider quota state.
- [ ] Test token exhaustion, cost exhaustion, systematic probing, model extraction attempts, high-volume scraping and periodic automation.
- [ ] Test abnormal account behavior (failed authentication bursts, session churn and client fingerprint changes); verify AISL emits signals only.
- [ ] Verify AASF alone decides account-level restrictions and enforcement; verify AISL signals cannot directly block/authorize accounts.
- [ ] Tune thresholds against representative traffic and document false-positive/false-negative rates; heuristics are not proof.
- [ ] Verify alert routing, dashboards, auditability, retention, privacy controls and incident runbooks.

## Sign-off — after Prompt 14 only

- [ ] Execute the full manual checklist only after Prompt 14 implementation and full architecture assembly.
- [ ] Attach test environment, configuration versions, trace IDs, screenshots/log evidence and reviewer sign-off.
- [ ] Record unresolved findings with severity, owner and due date; do not approve production rollout while critical/high findings remain open.
