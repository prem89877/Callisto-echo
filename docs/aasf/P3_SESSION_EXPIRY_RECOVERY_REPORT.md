# CALLISTO ECHO — Problem 4 — Prompt 3/9
## Session Expiry Detection & Safe Task Recovery

### Detection architecture
`Local Browser runtime -> BrowserSignals (allow-listed booleans, status code, URL) -> per-site SiteDetectionAdapter -> SessionHealthMonitor -> ACTIVE | EXPIRED | UNKNOWN -> AASF enforce_session()`.
Pure, stateless code. No LLM, network, storage or cached assessment is involved; the LLM may only be told the final status.

### Per-site adapters (`SiteDetectionAdapter`, versioned)
Login/authenticated path patterns (matched on the URL path only, query and fragment dropped), optional SSO login hosts, expiry status codes (default 401), and whether message/logout indicators count. No adapter, or more than one matching adapter, gives `UNKNOWN`.

### Session Health Monitor rules
- OTP, CAPTCHA, account restriction, maintenance (incl. 503), network failure (crash, transport error, 408) and website outage (500/502/504) are `UNKNOWN` with a distinct `Condition`; never expiry.
- `EXPIRED` only on affirmative signals: explicit expiry signal, site-supported logout/auth-error indicator, adapter expiry status, login indicator on a login path/host, or a confirmed redirect (`navigation_redirected=True`) from a verified same-site authenticated `previous_url` onto a `login_path` (stays fail-closed otherwise).
- `ACTIVE` needs the authenticated indicator, an authenticated path, no login path, and a host that belongs to the requested site. A page from another site or a bare path never yields `ACTIVE`.

### AASF enforcement (`security/session_enforcement.py`)
`enforce_session()` returns a `SessionDecision`: `EXPIRED` blocks all website actions, `UNKNOWN` blocks sensitive ones, `ACTIVE` only passes the session gate (separate authorization still applies).
- **Expiry after submission:** Accepting `external_action_in_flight=True` sets `external_action_outcome_unknown=True`, `allowed=False`, and `wore_should_pause=True` whenever the session is `EXPIRED` or `UNKNOWN`, so WORE checks the Action Intent Ledger / website before resuming and never retries blindly. AASF still does not mutate WORE state or checkpoints.
- **Audit helpers:** `session_decision_audit(decision)` and `recovery_audit(assessment, check)` return pure `(action, outcome, details)` payloads using `AUDIT_ACTION_BLOCKED` / `AUDIT_ACTION_ALLOWED` / `AUDIT_ACTION_RECOVERY`, sanitized with the stdlib `forbidden_fields` and `redaction` helpers (no database import) with no URLs, query strings, secrets or forbidden keys. Outcomes are limited to `success` / `denied` (matches the `audit_logs` CHECK constraint): allowed or gate passed = `success`, blocked = `denied`. Callers still write rows via `stage()` / `record_access()`.
- **Notification & pause contracts:** Exposes `wore_should_pause`, `request_reauth_notification` (AASF is the only source; SREM delivers), `reauth_dedupe_key()`, and `brem_may_create_session_notification()` (false for `AUTH_REQUIRED`).

### Recovery
`may_resume_recovered_task(assessment, RecoveryCheck)` / `recovery_blockers()` require: fresh `ACTIVE` assessment, verified account and site, retrieved checkpoint, rechecked external state, revalidated time-sensitive data and approvals, Action Intent Ledger checked, no unresolved unknown external action, fresh authorization, pending steps only. Blockers are listed by name for the audit log. WORE still owns run and checkpoint state.

### Files changed (4 files)
- `backend/app/services/session_health.py`
- `backend/app/security/session_enforcement.py`
- `backend/tests/test_session_health.py`
- `docs/aasf/P3_SESSION_EXPIRY_RECOVERY_REPORT.md`

### Tests
44 test cases (parametrized) covering all 16 required scenarios plus host mismatch, adapter versioning, notification ownership, redirect strengthening, expiry after submission, expiry before cancellation, failed re-authentication, OTP/CAPTCHA during re-auth, browser crash recovery, audit payload safety, audit outcomes matching the DB constraint, an AST check that no LLM/network module is imported, and an AST check that `session_enforcement.py` imports no database or web framework.
Command: `cd backend && pytest tests/test_session_health.py && ruff check app/services/session_health.py app/security/session_enforcement.py tests/test_session_health.py`
Status: executed here with a minimal local pytest stand-in (pytest/ruff could not be installed offline): 44 ran, 0 failed. Please run real `pytest` and `ruff` once in your environment.

### Known limitations
WORE, CCTDE, SREM, BREM, Action Intent Ledger and Section 16.2A are not in the repository. Therefore end-to-end workflow wiring, real signal collection, checkpoint persistence/resume, notification delivery, the 16.2A fallback and ledger-backed duplicate prevention are provided only as contracts and are not implemented or tested end to end. No parallel task-state machine, audit storage or notification engine was added.
