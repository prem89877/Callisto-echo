# Phase 2.1 (frontend) — Quick Command Input & Smart Suggestions

(The existing `PHASE_2_1_REPORT.md` is the backend report; this file is separate.)

## Status
Written and logic-tested. **Not run in a browser and not built**: the authoring sandbox had no
network, so `npm install` was impossible (no `node_modules`). Run the checks below yourself.

| Check | Result |
|---|---|
| `node --test tests/suggestions.test.ts` (11 tests) | **passed** |
| Existing logic tests (generation, demo-streaming, theme) | **passed** |
| `tests/message-content.test.ts` | could not run here (needs the `marked` package); same failure on the untouched upload |
| `tsc` on `lib/suggestions.ts` + `config/suggestions.ts` (strict) | **passed** |
| TSX files: syntax-only parse | **no syntax errors** (types/imports not resolved) |
| `npm run typecheck`, `lint`, `build` | **NOT run** |
| Manual: desktop/mobile input, Hindi/Hinglish typing, Enter / Shift+Enter, dismiss, themes, a11y | **NOT run** — checklist below |

## Files
Created: `config/suggestions.ts`, `lib/suggestions.ts`, `components/chat/suggestion-list.tsx`,
`tests/suggestions.test.ts`, this report.
Modified: `components/chat/assistant-input.tsx`, `components/chat/prompt-textarea.tsx`,
`components/chat/demo-conversation.tsx`, `components/chat/empty-conversation.tsx`.

## What changed
- Placeholder now invites a task in Hindi/Hinglish/English; textarea gets `dir="auto"`,
  `autoCorrect="off"`, `autoCapitalize="sentences"`; Safari IME Enter (keyCode 229) no longer submits.
- Clear (X) button appears when there is text.
- Suggestion chips: 4 on an empty conversation, 3 later (only while the input is focused and empty).
  One scrolling row on phones, wrapping on larger screens. Clicking fills the input (does not send).
  Dismiss (X) hides them; a lightbulb button in the toolbar brings them back.
- Chips are hidden while typing, loading, recording or when input is disabled.
- Already-sent suggestions are skipped; topic of the latest message (exact match or keyword) picks
  follow-ups. Pure, deterministic, edit-in-one-file (`config/suggestions.ts`).
- Reused: `Button`, `Tooltip`, `Container` spacing, existing colour tokens, `PromptTextarea`
  auto-resize, existing submit/clear/validation logic.

## Manual test checklist
1. Empty state: 4 chips visible; click one → text fills, caret at end, Enter sends, chip row gone.
2. Active chat: chips appear only on focus with empty input; type a letter → they hide.
3. Dismiss → lightbulb appears → click → chips return.
4. Enter sends, Shift+Enter adds a line, spaces-only cannot send, Hindi IME Enter confirms text.
5. Light/dark, 360px width, keyboard-only Tab order, screen reader labels.

## Known limitations
- Keyword matching is a small UI heuristic, not intent detection; unknown topics get starters.
- Chips can appear again after each reply while the input stays focused and empty.
- Hindi-script suggestions rely on the user's font support.

## Confirmation
No backend call, LLM, real AI, new dependency or external action was added. Frontend/local only.
