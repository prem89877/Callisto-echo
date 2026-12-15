# NEIA Prompt 4/5 — Completion report

Round: closes the gaps found when the first Prompt 4 patch was reviewed. This is an incremental
change on top of `neia-prompt4-complete.patch`.

## Files

Created: `docs/neia/PROMPT4_SPEC.md`, `docs/neia/PROMPT4_REPORT.md`, `neia/tests/humanstep.test.ts`,
fixtures `neia/tests/fixtures/{dynamic-roots,frame-swap,stale,pay}.html`.

Modified: `neia/src/security.ts`, `neia/src/infra/handoff.ts`, `neia/src/actions/engine.ts`,
`neia/src/bridge/serve.ts`, `neia/tests/harness/run.ts`, `docs/neia/BRIDGE.md`,
`docs/neia/PROMPT4_SECURITY_TEST_PLAN.md` (rewritten; it was stale).

## What changed

1. **CIMS human steps start the handoff.** A decision whose `humanSteps` are only
   `captcha|otp|authentication` now ends in `human_step_required` (`CIMS_HUMAN_STEP_REQUIRED`)
   instead of `navigation_blocked`. The request is remembered with its step. After a handoff that
   began after the block verified every listed step, the same decision is accepted for that origin.
   Wrong step, step verified before the block, or a changed step list do not count. `manual_review`
   and `other` stay manual-route blocks.
2. **Handoff starts itself.** When `action.execute` returns `human_step_required` with a known step,
   the bridge calls `handoff.begin` (`NEIA_AUTO_HANDOFF=0` disables). Python only calls
   `handoff.complete`.
3. **Probe failure recorded.** A blocked/failed probe marks the tab's frame `inspection: failed`
   (`InspectionCapability` = `unavailable`) in addition to blocking.
4. **Matrix extended:** A3, B3, D2, D3, E2, G5, G6.
5. **Documents:** spec (matrix, contracts, approval workflow, credential spec, provenance, CIMS
   consumption, ToS/anti-bot, handoff, test matrix, evidence schema, failure classes, acceptance
   criteria, limitations), this report, a current test plan, BRIDGE.md update.

Interfaces: `SecurityBoundaryError.humanSteps`, `assertCapability(..., { humanStepsDone })` (set
only by the engine), `ActionGate.open(step?) / mark() / verifiedSince()`, `BlockedRequest.step`.
The Python validator is unchanged: it still reports `CIMS_HUMAN_STEP_REQUIRED`; the handoff logic
lives only in NEIA.

## Tests executed (Linux, Node 22, headless Chromium 1243 from /opt/pw-browsers, `--no-sandbox`)

| Command | Result |
|---|---|
| `node --experimental-strip-types --test neia/tests/*.test.ts` (with Chromium) | **215 passed, 0 failed, 0 skipped.** Before this round on the same machine: 205 passed. The first report said 208; the difference was not investigated. |
| `neia/tests/humanstep.test.ts` (new, 10 tests) | **10 passed** |
| `neia/tests/harness/run.ts` | **PASS 19, FAIL 0, SKIPPED 0, BLOCKED 0** (A1–A3, B1–B3, C1, D1–D3, E1–E2, F1, G1–G6) |

Evidence file: `evidence/2026-12-14T23-35-56-018Z_unknown.json` in the zip (git-ignored in the
repo; `gitSha` is `unknown` because the run was made outside a git checkout).
Measured on this machine only: inspection latency 6.9–25.7 ms per row, injection latency 1.25 ms,
page-load overhead 3.4 ms (C1, median of 5). Token figures are characters/4 estimates.

**Not run:** `tsc` (no `@types/node` installed here; the root project typecheck fails on missing
frontend packages), ESLint, ruff, mypy, Python pytest (Python code unchanged this round),
Android/Termux, stock Chrome, headed mode, Windows, macOS, real websites, real CAPTCHA/OTP flows.

## Human handoff status
Implemented: state machine, gate, notices, verification from page signals, intent revalidation,
auto-start, CIMS-driven start. Verified: unit/wiring tests and the CAPTCHA block (G2). **Not
verified:** a full block → user acts → complete → resume run on a real challenge page.

## Still open
- No production AASF/CIMS adapters; provider ToS reviews not recorded.
- Matrix rows without execution: closed root created before the hook (fixture only), existing OOPIF
  and OOPIF context, hook too late, duplicate init, missed-root detection, scale factor, stale
  screenshot, DOM/accessibility disagreement, partial inspection failure, live anti-bot.
- A real page that makes the probe fail was not found, so the "failed probe recorded" path is
  tested with a fake CDP only.
- A click that navigates cross-origin is still checked afterwards, not at the click.

## Requirements before Prompt 5
Register real CIMS/AASF handlers, record provider reviews in CIMS, run the remaining matrix rows,
and run one real handoff end to end on a local CAPTCHA/OTP-style page.
