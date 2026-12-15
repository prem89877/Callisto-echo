# NEIA Prompt 3/5 — Completion report

## Files
Created: `neia/src/actions/` (`types`, `resolve`, `policy`, `recovery`, `probe`, `observe`,
`engine`), `neia/contracts/action-result.schema.json`, `neia/tests/actions.unit.test.ts`,
`actions.browser.test.ts`, `backend/app/neia/actions.py`, `backend/tests/test_neia_actions.py`,
`docs/neia/PROMPT3_*.md`.

Modified: `context/engine.ts` (`current`), `context/visual.ts` (shared `locateElement`),
`infra/session.ts` (`actions`), `infra/targets.ts` (network `seq`, type, path redaction),
`types.ts`, `errors.ts`, `index.ts`, `docs/neia/ARCHITECTURE.md`, manual checklist.

## Status
Element intelligence, actions, verification and recovery are implemented; see PROMPT3_SPEC.md.

## Tests executed (Linux, Node 22, headless Chromium shell 1243, `--no-sandbox` as root)
- `neia/tests/*.test.ts`: 54/54 passed.
- `tsc` over `neia/` with the project's strict options: clean.
- Python action contract: 7 cases passed through a minimal `pytest` stand-in (not real pytest).

**Not run:** ESLint, `npm test`, `npm run build`, real pytest, ruff, mypy, stock Chrome, headed
mode, Windows, macOS, the CI workflow, real websites.

## Measurements (median of 5, ~200 elements, local page, headless)
Verified checkbox click: 136 ms with a query target, 106 ms with an elementId target (both include
a fixed 100 ms post-click settle delay). Token, memory and page-load figures: not measured.

## Known limitations
- TS↔Python bridge is local stdio only (see BRIDGE.md).
- Risk detection by name covers English and a few Hindi words; JS-only buttons in other wording
  are not classified unless the caller sets `consequential`.
- The navigation policy covers `navigate` / `new_tab`, not navigations caused by clicks, and does
  not resolve DNS. Redirects are checked after the request was made.
- In-page checks run in the main world and can be falsified by a hostile page.
- `text` expectations do not see closed shadow roots.
- Query targets re-read the whole tab; there is no mutation-driven cache.
- No hover, drag, file upload; rotated/scaled iframes cannot be clicked.

## Requirements for Prompt 4/5
Wire `ApprovalPort` to AASF and the Action
Intent Ledger; AISL scanning of candidates and dialog text; audit logging; click-navigation policy.
