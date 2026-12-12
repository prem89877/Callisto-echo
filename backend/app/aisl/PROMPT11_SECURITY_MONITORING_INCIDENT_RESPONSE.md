# Prompt 11 — Security Monitoring & Incident Response

## MVP data flow

`AISL producers → SecurityEventInput → validation/redaction → hash-chained PostgreSQL events → detection rules → deduplicated PostgreSQL alerts → admin dashboard APIs → incident triage/actions → recovery verification`.

PostgreSQL is the MVP system of record. The optional OpenTelemetry bridge exports event metadata only; an OTel SDK/exporter is configured by deployment. SIEM/SOAR and a separate data lake remain post-MVP.

## Event contract and privacy

`SecurityEventInput` creates a unique event ID and requires source component, threat type, severity, action taken and timezone-aware timestamp. It supports user/tenant/task/agent/session/trace/tool-execution IDs, component/model/policy versions, threat category, verdict and opaque evidence references. Identifiers are syntax/length validated. `safe_attributes` is allowlisted and redacted; arbitrary text/content keys are dropped. Reviewer labels cannot be supplied through ordinary event ingestion.

Never send raw prompts, document bodies, passwords, OTPs, bearer tokens, API keys, secrets or full Aadhaar numbers. Evidence references must be opaque identifiers. Event records include previous/event SHA-256 hashes; per-tenant PostgreSQL advisory locks serialize writes. PostgreSQL rejects UPDATE/DELETE on event history and security review records.

Retention defaults: events 365 days from ingestion; reviewer ground-truth samples 730 days; forensic evidence uses an explicit bounded expiry (1–3650 days); closed incidents and their actions 730 days after closure; resolved/suppressed alerts 730 days after resolution when no retained incident refers to them. The PostgreSQL retention function advances chain checkpoints before purging expired event prefixes. Schedule `purge_expired_security_data` from a trusted service-role worker.

Forensic evidence is encrypted before persistence using AES-GCM (`ForensicCipher`) with a 32-byte base64 key and key ID supplied by a secret manager. There is no plaintext fallback. The responder evidence retrieval endpoint requires a short-lived AAL2/MFA grant (`view_forensic_evidence`), checks incident/evidence binding and expiry, verifies the payload hash after decryption, sends `no-store` binary content and appends an access audit action. Key rotation/decryption policy must retain access to historical key IDs through the secret manager.

## Detection rules

| Threat | MVP threshold | Window | Priority |
|---|---:|---:|---|
| Repeated prompt injection | 3 | 10 min | P2 |
| Unauthorized tool call | 1 | 5 min | P1 |
| Memory poisoning | 1 | 10 min | P1 |
| RAG anomaly | 1 | 10 min | P2 |
| Abnormal agent delegation | 2 | 5 min | P2 |
| Sensitive data leakage | 1 | 10 min | P1 |
| Suspicious model usage | 2 | 10 min | P2 |
| Cross-tenant access | 1 | 10 min | P1 |
| Repeated policy violation | 3 | 10 min | P2 |

Thresholds are explicit MVP defaults, not a trained classifier. Alert deduplication updates an existing alert instead of creating an alert storm. Rules run after event persistence in `safe_record_event`; PostgreSQL failure raises `PostgreSQLUnavailable` so security-sensitive callers can fail closed. Do not silently drop events.

## Metrics and dashboard APIs

Admin-only `/security-monitoring/dashboard`, `/alerts` and `/incidents` APIs expose operational dashboard data. Alert acknowledgement/resolution, reviewer ground-truth submissions, incident triage/actions and state transitions are also available. Every route requires a short-lived AAL2/MFA grant from the existing trusted `AdminPolicyProvider`; user metadata is never trusted and missing provider fails closed.

Metrics include event/alert/incident volume, threat counts, prompt-injection detection rate, false-positive/false-negative rates, unauthorized tool-call prevention rate, sensitive-data leakage incidents, memory poisoning detections, RAG anomaly detections, MTTD, MTTR and alert accuracy. Ground truth is stored separately in append-only `aisl_security_reviews`; reviewers submit TP/FP/TN/FN through the privileged review API. FN samples require an evidence reference and need not have a detected event. Rates remain `null` until sufficient independent review samples exist. The frontend visual dashboard is not part of this backend service and must consume these APIs after frontend auth is integrated.

## Incident response

Workflow: alert → triage → priority/impact/blast-radius assessment → containment → notification → forensics → recovery → verification → close. P1–P4 classification uses confidence, impact, data exposure and active workflow risk. Allowed state transitions are enforced; duplicate open incidents for one alert are serialized on PostgreSQL.

Containment/recovery actions are delegated to the owning system; AISL does not take over those systems:

- AASF: sole authorization authority for protected incident actions; AASF also owns tool-disable requests.
- WORE: pause task, safe-mode restart and gradual re-enable.
- UMCS: memory/document quarantine, memory/knowledge-base rollback and clean re-index.
- CIMS: credential rotation request.
- AISL: agent isolation, restricted processing, kill switches and post-recovery verification.
- Notification adapter: stakeholder notifications.

Every containment/recovery action except notification requires an explicit AASF `AUTHORIZED`/`APPROVED`/`ALLOW` result. Denials are recorded and downstream owner actions are not invoked. Adapter absence/failure is surfaced, never treated as success. No second workflow engine is introduced.

## Database and deployment controls

All Prompt 11 tables are RLS/FORCE RLS enabled, unavailable to `PUBLIC`, `anon` and `authenticated`, and restricted to server-side `service_role` access. Event and review records are append-only. `requirements.txt` includes AES-GCM cryptography and the OpenTelemetry API; deployment supplies the OTel SDK/exporter and secret manager.

## Remaining deployment/integration work

- Apply migration `0015` to an isolated test PostgreSQL database first; production only after explicit approval.
- Inject the trusted AASF admin policy provider and owner adapters for WORE, UMCS, CIMS, AISL and notifications.
- Configure the forensic key/key ID in a secret manager, define key rotation and schedule the retention function.
- Connect any detector producers not already using the AISL event sink; validate threat mappings against real producer reason codes.
- Connect the frontend security dashboard to these APIs using the application's authenticated admin session.
- Validate RLS, advisory-lock concurrency, append-only triggers, retention, AASF denial and owner API behavior on real PostgreSQL/deployed services.
- SIEM/SOAR and a separate data lake remain post-MVP.
