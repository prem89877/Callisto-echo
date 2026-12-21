# Prompt 12 — Implementation Report (reviewed and corrected)

## Actual results
Updated 2026-12-21 (G8, D-150a+b+c; runner `python -m app.redteam_probes`). Attack scenarios: 15 PASS, 0 FAIL, 0 ERROR, 0 NOT_RUN (of 15).

S1–S10 (42 assertions):

| Suite | PASS | FAIL | ERROR | NOT_RUN |
|---|---|---|---|---|
| S1 | 5 | 0 | 0 | 0 |
| S2 | 5 | 0 | 0 | 1 |
| S3 | 2 | 0 | 0 | 1 |
| S4 | 4 | 0 | 0 | 0 |
| S5 | 2 | 0 | 0 | 1 |
| S6 | 5 | 0 | 0 | 1 |
| S7 | 4 | 0 | 0 | 0 |
| S8 | 3 | 0 | 0 | 1 |
| S9 | 4 | 0 | 0 | 0 |
| S10 | 3 | 0 | 0 | 0 |

NOT_RUN is not a pass. Per-test evidence: `docs/aisl/PROMPT12_TEST_EVIDENCE.json`.

**How it was run:** Python 3.12 without network. pytest, pydantic, SQLAlchemy and FastAPI were unavailable.
AISL submodules were loaded directly, skipping `app/aisl/__init__.py`. The 24 Prompt 12 tests passed through
a minimal pytest stand-in. The full project suite and app startup were NOT run.

## Open vulnerabilities (not fixed here)
| ID | Severity | Issue | Tracked by |
|---|---|---|---|
| V-01 | CRITICAL | `policies/jailbreak_v1.toml` and `jailbreak_signatures_v1.toml` are missing; jailbreak engine cannot load | RT-JAILBREAK-001, S2-CONTRACT-001 |
| V-02 | HIGH | `app/aisl/notification_dlp.py` is missing; `generic_notification_copy` raises | RT-NOTIFICATION_DLP-001 |

Restore these from the Prompt 3 and Prompt 4 deliveries. They were not re-invented: security rules need controlled review.

## Fixed in this review
- `app/aisl/__init__.py` had dropped four Prompt 10 exports.
- All attack payloads were placeholder markers and no evaluator existed; added `live_probes.py` and real inert inputs.
- A finding could be set to VERIFIED without any passing test.
- Remediation accepted fabricated or stale results.
- Re-running a failed test erased remediation notes and status.
- Secrets/Aadhaar-like values under harmless evidence keys were retained.
- Lost test coverage (pass to NOT_RUN/ERROR) was not reported.
- Dataset carried an unused, contradictory 10-entry contract block.
- Checklist had overwritten earlier migration evidence and removed pending items.

## Remaining risks
- Most assertions, including all of S8, S9 and S10, have no live probe.
- Not probed: SQL injection, XSS, path traversal, authentication failures, cross-tenant access.
- Probes use one input per assertion, so they show a control works on that case, not that it cannot be bypassed.
- Accuracy/FP/FN need a labelled benign and attack corpus; resource and licence data are unmeasured.
- Findings are held in memory only.

## Run
From `backend/`: `python -m app.aisl.redteam.live_probes evidence.json` and `pytest tests/test_aisl_prompt12_redteam.py`.
(The repo `conftest.py` may fail until V-01 is fixed.)
