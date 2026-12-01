# CALLISTO ECHO — Phase 1.6 Report

## 1. Status
**Phase 1 code: audited, fixed and verified in a browser harness. NOT fully verified.**
`npm install`, `tsc`, ESLint and `next build` could NOT be run in the audit environment (no network, so
dependencies could not be installed). Run them once on your machine (see section 10). Until they pass,
Phase 1 acceptance is not fully confirmed.

## 2. Files changed (20 files in the zip, 3 to delete)
Modified: `README.md`, `package.json`, `tsconfig.json`, `app/globals.css`,
`components/chat/{assistant-input,assistant-response,demo-conversation,empty-conversation,generation-error,generation-indicator}.tsx`,
`components/layout/{app-shell,header,mobile-drawer}.tsx`, `components/ui/button.tsx`, `hooks/use-simulated-generation.ts`.
Added: `tests/{generation,message-content,demo-streaming,theme}.test.ts`, `docs/PHASE_1_6_REPORT.md`.
**Delete manually:** `app/page.tsx`, `components/chat/message-content.tsx`, `components/chat/message-error.tsx`.

## 3. Bugs discovered
1. CRITICAL: `app/page.tsx` and `app/(workspace)/page.tsx` both resolve to `/`; Next.js rejects this, so the build fails (found by code reading, not by running the build). The old file was also a "Coming soon" placeholder with hardcoded `violet`/`zinc` colors.
2. Fast double Enter sent two user messages but only one reply (orphan user message). Reproduced on the original code: 4 user bubbles vs 3 replies.
3. Dark mode: white text on primary `#3B82F6` is 3.68:1 (fails AA 4.5:1).
4. Light mode: muted text on the error tint was 4.22:1 (fails AA).
5. No page `<h1>` in conversation view (title was a `<p>`); the empty state had its own `<h1>`.
6. No skip link. Mobile drawer: focus not moved in, no Tab trap, focus not restored, no `aria-expanded` on the menu button.
7. Duplicate screen-reader announcements (two `role="status"` for the same generation state).
8. Dead duplicates: `message-content.tsx` (replaced by the Markdown renderer), `message-error.tsx` (replaced by `generation-error.tsx`).
9. No `typecheck` / `test` scripts.

## 4. Bugs fixed
All of the above. Details: drawer focus management and Tab trap; `aria-expanded`/`aria-haspopup` on the menu button;
skip link + `main#main-content`; header title is the `<h1>`, empty state is an `<h2>`;
dark `--on-accent` = `#0B0F19` (5.2:1) with a new `--on-accent-secondary` (white) for the hover state (6.7:1);
error tint `bg-danger/5` (muted text 4.58:1 light / 6.53:1 dark);
`GenerationIndicator announce={false}` inside messages; `onSubmit` may return `false` so rejected text is kept and no orphan message is created;
hook exposes a synchronous `isRunning()`.
Theme tokens were verified to match the spec exactly (light and dark); no token values were changed.

## 5. Commands executed (audit environment)
- `npm ci` — FAILED (no network); dependencies not installed.
- `node --experimental-strip-types --test tests/*.test.ts` (= `npm test`).
- Browser harness (not included): esbuild bundle of the real components + Tailwind v4 compiled from `app/globals.css`, React 19.2.8 in StrictMode, headless Chromium via Playwright. Only `lucide-react` icons were stubbed; Next.js itself was not used.
- Contrast ratios computed with a script.

## 6. Actual test results
- `npm test`: 20 tests, 20 passed, 0 failed (state helpers, Markdown lexing, URL/entity safety, mock-script picking, exact color tokens, AA contrast pairs).
- Chromium harness: 83 checks, 83 passed, 0 failed, no console errors or warnings. Covered: send message, empty/whitespace prevention, Enter vs Shift+Enter, Enter blocked while busy, thinking → streaming → complete on ONE message, Markdown (headings, lists, table, code, quote, task list), HTML/`javascript:` links inert, Stop via button and Esc (partial text kept, can send again), error state + Retry on the same message, Copy response (clipboard content checked), theme light/dark/system/persist-after-reload, exact computed colors, double-Enter race, desktop 1280 / tablet 768 / mobile 375 (no horizontal overflow, input in view, code and table contained), drawer open/Esc/close/backdrop/resize, focus trap and focus return, skip link, attachment and voice UI labelled preview-only.
- NOT run: `tsc --noEmit`, `eslint .`, `next build`, `next dev`. Their status is unknown.

## 7. Remaining known issues
- Type check, lint and production build are unverified (see section 1).
- No React component-test framework in the project, so UI interaction tests live only in the (unshipped) harness; shipped tests cover pure logic only.
- Sidebar "New task", "Task history" and "Settings" are placeholders (they only close the drawer).
- Border contrast is low by design (12% mix, ~1.3:1); inputs rely on the accent focus ring. Consider a stronger input border if strict WCAG 1.4.11 is required.
- CSS tooltips are hover/focus only (not shown on touch).
- Message components are not memoized; not changed (no measured problem).

## 8. Dependencies
Added: none. Removed: none. (`package-lock.json` unchanged.) Scripts added: `typecheck`, `test`. `tsconfig.json`: `allowImportingTsExtensions` (needed by the tests).

## 9. Final structure (changes only)
```
app/        layout.tsx, globals.css, (workspace)/{layout,page}.tsx      (app/page.tsx removed)
components/ chat/ (message-content, message-error removed) layout/ ui/ workspace/ theme/
tests/      generation, message-content, demo-streaming, theme  (*.test.ts)
docs/       PHASE_1_6_REPORT.md
```

## 10. Manual steps
1. Delete `app/page.tsx`, `components/chat/message-content.tsx`, `components/chat/message-error.tsx`.
2. Run: `npm install && npm run typecheck && npm run lint && npm test && npm run build`. Fix and report any failure.
