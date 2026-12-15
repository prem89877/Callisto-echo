# NEIA Prompt 2/5 — Completion report

## Files
Created: `neia/src/frames/manager.ts`, `neia/src/context/` (10 files), `neia/contracts/context-ir.schema.json`,
`context-delta.schema.json`, `neia/tests/context.unit.test.ts`, `context.browser.test.ts`,
`backend/app/neia/` (2 files), `backend/tests/test_neia_context_ir.py`, `docs/neia/PROMPT2_*.md`.

Modified: `neia/src/infra/targets.ts` (frame events, `preScript`, `Runtime.enable`), `infra/session.ts`
(`context` getter), `perception/inspect.ts` (optional `onDocument`), `index.ts`, `docs/neia/ARCHITECTURE.md`.
Existing interfaces are additive only.

## Modules completed
Frame manager, target attachment, context and accessibility engines, visual evidence, reconciliation,
IR 1.0 with delta 1.0, Python validation and delta application.

## Pending
TS↔Python transport, vision model use, actions and approval, mutation-driven dirty tracking.

## OOPIF capabilities
Verified in Chrome: new OOPIF hook before page scripts, parent mapping, bounds, hit test, navigation,
OOPIF → in-process → OOPIF. Unit-tested only: existing OOPIF, failed registration, transformed iframe.
Not tested: nested OOPIFs.

## Tests executed (Linux, Node 22, Chrome for Testing 158, `--no-sandbox` as root)
- `neia/tests/*.test.ts`: 36/36 passed (19 earlier, 17 new).
- TypeScript check of `neia/` with the project's compiler options: clean.
- Python: 9 cases passed through a minimal `pytest` stand-in (pytest is not installed here).
- Captured IR and delta validated against both schemas and applied in Python.

**Not run:** ESLint, `npm test`, `npm run build`, real pytest, ruff, mypy, AISL scan end to end,
branded Chrome, headed or high-DPI mode, Windows, macOS, the CI workflow.

## Performance (median of 5, headless, one OOPIF, local server)
| Elements | Capture | One-element reconcile | Full IR | Unchanged delta |
|---|---|---|---|---|
| 52 | 29 ms | 1 ms | 27 KB | 0.4 KB |
| 202 | 87 ms | 1 ms | 102 KB | 0.4 KB |
| 500 | 157 ms | 1 ms | 253 KB | 0.4 KB |

Use a query for model context: the full IR is large.

## Known limitations
- Deltas reduce what is sent; each capture still reads the whole tab.
- Card, table and heading context are heuristics; `colspan`/`rowspan` are not resolved.
- Confidence is a fixed heuristic, not a probability.
- `Runtime.enable` is observable by some pages.
- `DOM.getNodeForLocation` takes document coordinates on Chrome 158; other versions are unverified.

## Requirements for Prompt 3/5
Choose the transport; define action types and which need approval; require `reconcile` before and after
each action; set a navigation/SSRF policy; run the full CI on stock Chrome.
