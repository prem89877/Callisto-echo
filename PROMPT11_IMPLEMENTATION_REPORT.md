# CALLISTO ECHO — AISL Prompt 11 Implementation Report

## Included implementation

- Structured event contract with required-field validation, metadata correlation, allowlisted attributes and secret/PII redaction.
- PostgreSQL event persistence, per-tenant advisory locking, SHA-256 hash chain, append-only trigger and retention checkpoints.
- Detection rules for all nine requested threat families and deduplicated PostgreSQL alerts.
- Admin-only dashboard, alert, incident, review and forensic-evidence APIs protected by trusted AASF-backed AAL2/MFA grants.
- OpenTelemetry metadata-only bridge; no prompts, document bodies or credentials are exported.
- Ground-truth TP/FP/TN/FN review records with false-negative/true-negative evidence references and metrics.
- AES-GCM forensic evidence encryption, authenticated decryption, hash verification, restricted retrieval and access audit.
- P1–P4 classification, incident state transitions, duplicate-open incident locking and containment/recovery owner adapters.
- AASF authorization is checked before all containment/recovery actions except stakeholder notification. Denials and authorization/owner failures are recorded; downstream owner calls are not made after a denial.
- Retention rules for events, evidence, incidents/actions, alerts and review samples.

## Review fixes (audit after delivery)

- Migration 0015: `down_revision` was `0014` (does not exist; head is `0013`) → fixed to `0013`. Alembic now shows a single head `0015`.
- Migration 0015: `aisl_purge_expired_security_data()` returned 5 columns but `RETURN QUERY` produced 6 → added `reviews_deleted` (would have failed at runtime).
- Migration 0015: RLS/grant/trigger/function section is now PostgreSQL-only and role grants are guarded with `pg_roles` checks (same pattern as migration 0013); downgrade is dialect-safe. Check-constraint names aligned with the model.
- `orchestrator._emit` did not forward request metadata, so AISL events had no tenant/user/agent/session/trace IDs (tenant-scoped detection and chain were effectively global). Now forwarded; the sink allowlists and validates IDs.
- `PostgresAISLEventSink.to_input`: empty `content_ref`, or any ID/policy version failing validation (e.g. `run_id` > 128 chars), raised and lost the whole event → invalid values are now dropped, event is kept.
- Metrics: unauthorized-tool-call prevention rate ignored AISL `BLOCK`/`QUARANTINE` verdicts (always ~0) → fixed. MTTD/MTTR and alert creation no longer crash on naive/aware datetime mixes.
- API: actions on a `CLOSED` incident now return 409.
- Tests: a stale test built `AislSecurityAlert(review_label=...)` and contradicted itself → rewritten against `AislSecurityReview`; +3 tests (prevention rate, empty content_ref, correlation IDs/bad IDs). 27 Prompt 11 tests pass.

## Verification performed

- Python compilation validation: passed. Ruff: changed Prompt 11 files clean (E501 suppressed only in migration 0015 for literal SQL).
- Alembic offline SQL generation through revision 0015: passed; SQL includes RLS/FORCE RLS, service-role grants, append-only triggers, review table and retention procedure.
- API module import and route registration: passed (10 routes).
- 27 Prompt 11 tests pass (SQLite, conftest bypassed); Prompt 5–10 AISL regression suites pass (isolated).
- Alembic offline SQL 0013→0015 generated on PostgreSQL dialect.

## Not claimed as verified

- Full backend suite not run: the project zip is missing Prompt 3 files `backend/app/aisl/policies/jailbreak_v1.toml` and `jailbreak_signatures_v1.toml`, so `app.main` import fails in conftest. Restore them from your repo.
- **No AISL migrations (0010–0015) have been run.** All AISL migrations will be applied together after Prompt 14. Migration 0015 has not been applied to any database.
- Live PostgreSQL RLS/advisory-lock/trigger/retention behavior, actual KMS key rotation, deployed OTel exporter, and WORE/UMCS/CIMS/AASF/notification provider calls require configured infrastructure.
- The backend dashboard APIs are implemented; frontend dashboard visualization/authenticated browser integration remains a separate UI integration task.
- Manual checks remain deferred until Prompt 14 implementation and full AISL architecture assembly are complete.
