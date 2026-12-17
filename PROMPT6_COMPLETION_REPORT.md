# Prompt 6/7 Fix Pass — Completion Report

**Files created:** see `FILES-CHANGED-P2-PROMPT6.txt` (NEW list): `audit_envelope.py`, `usage_aggregation.py`, `bbps/guard.py`, `bbps/fallback.py`, evidence hooks and schema, 14 `test_p2_prompt6_*.py` files, 10 fixture files, future real-world test plan, this report.
**Files modified:** `reliability/__init__.py` (docstring restored), `reliability/token_policy.py`, `bbps/contracts.py`, `audit_event.schema.json`, `test_prompt6_token_policy_bbps.py`, `tests/conftest.py`, `backend/.gitignore`, `docs/PROMPT6_AUDIT_PRIVACY_COST_BBPS_TESTING.md`.

| Area | Status |
|---|---|
| Audit envelope (producer, validator, mapper, reader) | Implemented on the existing `SecurityAuditEvent`; no new store or columns (migration head `0026` is asserted by existing tests). NOT INTEGRATED into IARE/WORE callers |
| Privacy controls | Documented as a control -> code -> test table; admin reason, admin audit row, `SecurityAuditEvent` retention job, app-level encryption and a separate audit-read permission are marked NOT IMPLEMENTED |
| Token optimization | Classifier, `ModelRequirements` bridge (no provider/model choice), immutable control flags, safer manifest, evidence dedupe, cache eligibility. No measured savings claimed |
| Cost monitoring | Pure per-task aggregation; unknown cost stays unknown (`cost_complete: false`); no price table, dashboard or default alert thresholds |
| BBPS | Bound verification through `classify_action_outcome`; typed errors; order-enforcing client; fallback decisions. No partner, endpoint, limit or real call. `DuplicatePaymentGuard` has no production implementation; `AASFApprovalVerifier` has no test |
| Matrix | Fixtures plus tests call the real modules where they exist; gaps recorded as BLOCKED |

## Tests actually executed

The authoring sandbox had **no pytest, jsonschema, sqlalchemy, pydantic, aiosqlite, ruff or mypy and no network**. The required commands were therefore **NOT run**:

- `python -m pytest -q tests/test_prompt6_token_policy_bbps.py tests/test_p2_prompt6_*.py tests/test_prompt5_reliability.py`
- `ruff check app tests`
- `mypy app`
- the full backend suite

What was run instead: `python -m compileall -q app tests` (passed), and the 15 files `tests/test_p2_prompt6_*.py` plus `tests/test_prompt6_token_policy_bbps.py` under a **local stand-in runner** (not pytest; sqlalchemy/pydantic/fastapi stubbed, jsonschema and aiosqlite absent): **219 passed, 6 skipped, 3 failed**.

- 3 failed: the tests that need `jsonschema` (two existing schema tests in `test_prompt6_token_policy_bbps.py` and `test_audit_schema_is_valid_draft_2020_12`). The failures are the missing library, not an observed schema defect, but those three have not passed anywhere.
- 6 skipped: 5 BLOCKED matrix cases (missing identifier, spoken similar-sounding amounts, context-dependent, multiple bookings, already completed) and the owner-filter DB test (needs aiosqlite).
- `tests/test_prompt5_reliability.py` could not be imported (needs jsonschema) and was not run. Line length was checked with a script (100 limit); ruff/mypy typing is unverified.

## Synthetic versus real-world validation
All tests are synthetic or mocked. No real provider, BBPS partner, financial account or authorized browser was used. `docs/p2_prompt6/FUTURE_REAL_WORLD_TEST_PLAN.md` lists every real-world case as NOT_RUN.

## Known limitations
No runtime emits envelopes; details-only storage filters by `task_id` in Python; the AISL sensitive-data scan is fail-closed and may reject unusual caller-supplied IDs; the three jsonschema tests and the DB owner-filter test need a real environment; PostgreSQL RLS tests were not run.

## Requirements for Prompt 7
Run the pytest/ruff/mypy/full-suite commands above in a full environment and fix what they show; add a test for `AASFApprovalVerifier`; decide on indexed envelope columns (revision 0027 plus updating the head assertions in `test_migrations.py`); wire task/execution IDs through IARE/WORE/UMCS; implement the UMCS-backed duplicate guard; decide admin reason/audit and `SecurityAuditEvent` retention; approve a retention policy.
