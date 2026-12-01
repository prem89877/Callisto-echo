# Phase 2.3 (frontend) — Keyboard Shortcuts & Fast Interaction

(`PHASE_2_3_REPORT.md` is the backend report; this file is separate.)

## Status
Written; **pure logic tested, UI NOT run**. The sandbox had no network, so `npm install`
was impossible: no browser, no `typecheck`, `lint` or `build` was possible. Treat the UI
behaviour below as untested until you run the checklist.

| Check | Result |
|---|---|
| New logic tests (shortcuts, labels, guards, overlay stack, history, workspace registry): 25 | **passed** |
| All logic tests together | 53 passed; `message-content.test.ts` cannot run here (needs `marked`), same on the untouched upload |
| `tsc --strict` on the pure `lib/` and `config/` files | **passed** |
| TSX/TS syntax-only parse | no syntax errors |
| `npm run typecheck / lint / build`; every manual check below | **NOT run** |

## Files
Created: `config/shortcuts.ts`, `lib/{platform,shortcuts,overlay-stack,command-history,workspace-actions}.ts`,
`hooks/{use-platform,use-overlay,use-modal-focus,use-global-shortcuts}.ts`,
`components/ui/kbd.tsx`, `components/layout/{shortcuts-dialog,shortcuts-help}.tsx`,
`components/workspace/workspace-actions-context.tsx`,
`tests/{shortcuts,overlay-stack,command-history,workspace-actions}.test.ts`, this report.
Modified: `components/layout/{app-shell,header,sidebar,mobile-drawer}.tsx`, `components/ui/button.tsx`
(prop type only, so `ref` is accepted), `components/chat/{assistant-input,prompt-textarea,demo-conversation,quick-actions}.tsx`.

## Shortcuts
| Keys (macOS) | Action |
|---|---|
| Ctrl+K (Cmd+K) | Focus the command input |
| Ctrl+Shift+O (Cmd+Shift+O) | New conversation (also the sidebar's New task button) |
| Esc | Close the topmost open thing: dialog, drawer, quick-actions panel, suggestions. With nothing open it still stops a running reply |
| Enter / Shift+Enter | Send / new line (unchanged from Phase 2.1) |
| Up / Down | In the command input: Up on an empty box restores the previous command, keep pressing for older ones; Down walks forward and ends empty |
Wrong-platform modifiers are ignored (e.g. Ctrl+K on a Mac is left to the OS/Emacs-style editing).
Shortcuts are skipped inside other text fields, and while a modal is open. They do work inside the command box.

## Design / state
- `lib/overlay-stack.ts`: one list of open overlays; Escape closes the newest. Used by the drawer,
  the shortcuts dialog, the Quick Actions panel and suggestions (`useOverlay`).
- `lib/workspace-actions.ts` + context: lets the shell/sidebar call "focus input" and "new conversation"
  on the workspace without sharing chat state. The workspace registers while mounted.
- New conversation: cancels any reply, empties the chat, keeps your unsent draft, focuses the input,
  announces "New conversation started." in the input's status line.
- Command history lives in `DemoConversation` (typed commands and quick actions), session only.
- Drawer now uses the shared `useModalFocus` (focus in, Tab trap, scroll lock, focus return) instead of its own copy.

## Accessibility changes
- Keyboard icon button in the header (`aria-haspopup="dialog"`, `aria-expanded`); dialog has
  `role="dialog"`, `aria-modal`, labelled title, Tab trap, Esc/backdrop/close button, focus returns to the button.
- Shortcut keys are read out in words ("Control plus Shift plus O").
- Command box has `aria-keyshortcuts`; sidebar New task button too.
- Quick Actions: arrow keys, Home and End move between actions; Esc closes the panel and returns focus to its button.
- Focus goes back to the menu button after the drawer closes, unless focus was deliberately moved to the input
  (New task from the drawer). Explicit return target fixes Safari/Firefox on macOS, which do not focus buttons on click.
- Mobile: the dialog is a bottom sheet and says shortcuts need a physical keyboard.

## Manual checklist (please run)
1. Ctrl/Cmd+K from the page, from the header buttons and from inside the input: input focused. Not while the shortcuts dialog is open.
2. Ctrl/Cmd+Shift+O mid-reply: reply stops, chat empties, status line says so, focus in input, draft kept.
3. Esc order: open drawer, then Esc closes it; open the dialog, Esc closes it and focus is on the keyboard icon;
   during a reply Esc stops it; Esc with suggestions visible hides them.
4. Up/Down history with a typed command and with a quick action; multi-line command moves the caret before recalling.
5. Labels show Ctrl on Windows/Linux and Cmd on Mac; sidebar hint only on desktop.
6. Tab order and focus rings in header, dialog, drawer, Quick Actions; light/dark; 360px width.
7. Phases 1, 2.1, 2.2 flows still work (send, Stop, Retry, suggestions, quick actions, scenarios).

## Known limitations
- Some browsers reserve Ctrl/Cmd+Shift+O (bookmarks/library). Pages usually can override it, but if yours
  does not, use the sidebar's New task button.
- No visual flash on Ctrl+K beyond the focus ring; New conversation is announced in the status line.
- Command history resets on reload and is not cleared by New conversation.
- Not verified in a browser or with a screen reader yet.

## Confirmation
Frontend only. No backend, API, AI, intent detection, new dependency or external action.
