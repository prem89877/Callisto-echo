# Phase 2.2 (frontend) — Quick Actions & One-Tap Shortcuts

(`PHASE_2_2_REPORT.md` is the backend report; this file is separate.)

## Status
Written and logic-tested. **Not run in a browser, not built**: no network in the authoring
sandbox, so `npm install` was impossible. Icons (`Undo2, Wallet, Ban, Plane, Hotel, TrainFront,
ShoppingBasket, Receipt, BellPlus, MessageSquareWarning, Zap, ChevronDown`) were not checked
against lucide-react 0.468 here; `npm run typecheck` will flag any missing name.

| Check | Result |
|---|---|
| `tests/quick-actions.test.ts` (5) + `suggestions` (11) + older logic tests | **28 passed** |
| `tests/message-content.test.ts` | cannot run here (needs `marked`); same on untouched upload |
| TSX syntax-only parse | no syntax errors |
| `npm run typecheck / lint / build`, manual browser checks | **NOT run** |

## Files
Created: `config/quick-actions.ts`, `components/chat/quick-actions.tsx`, `tests/quick-actions.test.ts`, this report.
Modified: `components/chat/demo-conversation.tsx`, `components/chat/assistant-input.tsx`
(optional `inputRef` prop only), `components/chat/empty-conversation.tsx` (optional `children`).

## Actions
Primary (6): Track Return, Search Flights, Add Grocery Items, Check Bills, Check Refund, Search Hotels.
Under "More actions" (4): Explore Cancellation, Search Trains, Create Bill Reminder, Track Complaint.
Commands live in `config/quick-actions.ts`.

## Interaction & state
- A tap calls the same `handleSubmit` the typed input uses, so the command is a normal user
  message and the same simulated reply runs. No new chat or message state.
- Duplicate guard: `handleSubmit` already refuses while a run is active (ref-based); buttons are
  also `aria-disabled` while busy (not `disabled`, so keyboard focus is kept) and ignore clicks.
- A half-typed draft in the input is not touched or sent.
- Empty chat: full block replaces the "No conversation yet" box, 2 columns on phones, wrapping row from `sm`.
- Active chat: collapsed "Quick actions" bar above the input; opens a small panel, closes after a tap.
- Keyboard-activated actions return focus to the input; taps do not (keeps the phone keyboard closed).
- Local state only: `showMore` and `open` inside `QuickActions`.

## Manual checklist
1. Tap each of the 10 actions (expand More): the exact command appears as a user message.
2. Double-tap fast: one message only. Tap during a reply: ignored.
3. More/Fewer toggles; Tab/Enter/Space work; focus ring visible.
4. Light/dark, 360px width (44px high buttons), mid-conversation bar opens/closes.
5. Typed text survives a quick action; Phase 1 chat, Stop, Retry, scenarios still work.

## Known limitations
- Commands are fixed Hinglish text; the simulated reply is the generic Phase 1 mock.
- The collapsed bar always shows during conversations (small, one line).
- Not tested in a browser yet.

## Confirmation
No backend, LLM, real AI, intent detection, new dependency, or real booking/cancellation/payment/order.
