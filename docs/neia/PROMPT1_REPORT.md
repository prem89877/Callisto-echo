# NEIA Prompt 1/5 — Completion report

## Files
Created: `neia/` (source, tests, contract, package.json), `docs/neia/`.
Modified: `package.json` (`test:neia`), `.github/workflows/ci.yml`, `README.md`.
No existing application or backend code was changed.

## Implemented
Profile manager, launcher and lifecycle, CDP pipe controller, target/tab/window manager, early
injection, network metadata, frame-aware DOM/Shadow/AX inspection, hook integrity report,
inspection states, compact snapshot, JSON/TS/Python-field contracts.

## Pending
Actions and verification, visual grounding, element identity/context reconciliation, agent layer,
TS↔Python transport, profile encryption and AASF `browser-profiles` sync, navigation policy.

## Tests executed (Linux, Node 22, Chrome for Testing headless shell 158, `--no-sandbox` as root)
- `npm run test:neia`: all 19 passed. Without a browser, the integration suite is skipped.
- `npm test`: 76/76. `npm run typecheck`: clean. `npm run lint`: 0 errors, 1 warning that was
  already there (`sidebar.tsx`). `npm run build`: succeeded.

**Not run:** branded stock Chrome, headed mode, Windows, macOS, the new CI step, backend tests,
an end-to-end AISL scan of a real snapshot.

## Dependencies
Runtime: Node 22.6+, Google Chrome (`NEIA_CHROME_PATH` to override). No new packages.

## Needed for Prompt 2/5
Run the tests on the target OS with stock Chrome; choose the TS↔Python transport (stdio or
authenticated local IPC); decide the element-identity scheme across document changes; define which
actions require approval.
