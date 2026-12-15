# NEIA Prompt 4/5 — Security test plan and status

Specification: `PROMPT4_SPEC.md`. Execution record and results: `PROMPT4_REPORT.md`.
This file lists how to reproduce the tests and what each layer proves. It replaces the earlier
"fix round 2" text, whose counts (110 passed, separate `.patch` files) no longer apply.

## How to run

```
# Unit + integration suites (Chromium suites skip themselves without a browser)
NEIA_CHROME_PATH=/path/to/chrome NEIA_NO_SANDBOX=1 \
  node --experimental-strip-types --test neia/tests/*.test.ts

# Evidence matrix A–G (writes neia/tests/evidence/<run>.json; git-ignored)
NEIA_CHROME_PATH=/path/to/chrome NEIA_NO_SANDBOX=1 \
  node --experimental-strip-types neia/tests/harness/run.ts
```
`NEIA_NO_SANDBOX=1` only in root containers/CI. Without a browser the harness records SKIPPED; a
browser that cannot start records BLOCKED. Neither is ever reported as PASS.

## Layers

| Layer | Files | Needs Chromium | Proves |
|---|---|---|---|
| Contracts and gates | `security.test.ts`, `humanstep.test.ts`, `redaction.test.ts`, `provenance.test.ts`, `evidence.test.ts` | no | CIMS/AASF validation, CIMS human steps, redaction, provenance, evidence schema |
| Bridge | `bridge.test.ts`, `handoff.wiring.test.ts`, `humanstep.test.ts` | no | fail-closed ports, handoff messages, auto-handoff |
| Engine and perception | `actions.*`, `context.*`, `blocking*`, `enforcement.browser.test.ts`, `session-audit.browser.test.ts` | partly | actions, challenge blocking, CIMS in a real tab |
| Evidence matrix | `harness/run.ts` | yes | rows A1–G6 on local fixtures |
| Python mirror | `backend/tests/test_neia_*.py` | no | same validators and redaction in Python |

## Matrix rows

See the table in `PROMPT4_SPEC.md` §9. Each row records the metrics of `neia.test-evidence/1.0`.
A row can be `verified` only when it was executed and passed.

## Capability status

| Capability | Designed | Implemented | Verified by execution |
|---|---|---|---|
| CIMS gate (navigate, click, fill, frames, redirects, after approval) | yes | yes | yes: fake-CDP tests and Chromium suites |
| CIMS human steps → handoff → accept after verification | yes | yes | yes: `humanstep.test.ts` (fake CDP); not with a real CIMS adapter |
| AASF receipt binding, expiry, fingerprint, pending/denied | yes | yes | yes: fake-CDP tests; G5 in Chromium (no AASF port) |
| AASF / CIMS production adapters | yes (ports) | **no** | no |
| Local handoff state machine and auto-start | yes | yes | unit/wiring tests; no real CAPTCHA/OTP page |
| Probe failure (CSP-style) recorded as `inspection: failed` | yes | yes | fake-CDP test only; a real page that actually blocks the probe was not found |
| Redaction (TS and Python) | yes | yes | unit tests |
| Shadow/frame/identity/visual rows | yes | yes | harness rows listed in the report |
| OOPIF adversarial cases, hook-too-late, scale factor, stale screenshot | yes | partly | **not executed** |
| Provider ToS review, real websites | – | – | **not done** |

## Acceptance criteria

See `PROMPT4_SPEC.md` §12. Known limitations: §13.
