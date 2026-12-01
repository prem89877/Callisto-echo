# Phase 2.4.1 — Responsive UX & Mobile Optimization

## Status
Implemented and tested in a real browser (Chromium via Playwright). Not run: `npm run build`, `npm run lint`,
`npm run typecheck`, because the sandbox had no network and no `node_modules` (Next, `@types/react`, `eslint`
missing). Please run `npm install && npm run typecheck && npm run lint && npm test && npm run build` once on your machine.

## Files
Created: `hooks/use-visual-viewport.ts`, `lib/viewport.ts`, `tests/viewport.test.ts`, `docs/PHASE_2_4_1_REPORT.md`
Modified: `app/layout.tsx`, `app/globals.css`, `components/ui/{button,segmented-control,tooltip}.tsx`,
`components/layout/{app-shell,header,mobile-drawer,nav-item,shortcuts-dialog,sidebar}.tsx`,
`components/chat/{attachment-button,attachment-list,conversation-container,demo-conversation,empty-conversation,prompt-textarea,quick-actions,suggestion-list,voice-input-button}.tsx`

## Improvements
- **Keyboard:** viewport now `viewport-fit=cover` + `interactive-widget=resizes-content`. A small hook (`useVisualViewport`) fits the app to the visible area on iOS while the keyboard is open (only on touch devices, only when the height shrinks >150px). Chat stays pinned to the latest message when the keyboard opens/closes. On short landscape phones the demo bar and compact Quick Actions step aside.
- **iOS zoom:** input text is 16px on touch devices (15px with a mouse, unchanged), so Safari no longer zooms on focus.
- **Touch targets:** new `coarse:` variant (`pointer: coarse`). Buttons/nav items grow to 40–44px on touch; mouse sizes are unchanged. Attachment remove buttons and suggestion chips are bigger on touch.
- **Text wrapping:** Quick Action labels wrap on phones instead of being cut off.
- **Safe areas:** header, drawer and composer respect notch/home-indicator insets. Closed drawer no longer leaks a shadow on the screen edge.
- **Layout:** tighter chat padding on phones, input height capped at 40% of visible height, tooltips can align to the left edge, `overscroll-contain` on inner scrollers, no-delay taps.
- Desktop design, themes (both palettes) and all functionality are unchanged; no new dependencies.

## Tests performed (actual results)
Harness: the real components bundled with esbuild + Tailwind 4.3 CSS, loaded in Chromium. (Icons were stubbed, `next` not used.)
- Viewports: 320×568, 360×640, 390×844, 430×932, 844×390, 768×1024, 820×1180, 1024×768, 1280×800, 1920×1080, 600×700 — light and dark (22 runs), each across 6 demo states (Conversation, Markdown, Long text, Error, Empty, Input off): **no page-level horizontal overflow, no JS errors, background colors match tokens (#FFFFFF / #0B0F19)**. Code blocks/tables scroll inside themselves, as designed.
- Touch targets on touch viewports: all controls ≥ 36px, almost all ≥ 40px.
- Interactive checks (40 assertions, both themes): drawer open/Escape/backdrop/focus return/focus trap, auto-close at desktop width, shortcuts sheet fits screen, chat scroll starts at latest, keyboard simulated by shrinking the viewport (shell fits, input and header visible, chat stays pinned), textarea height cap, desktop sidebar/width/font/36px buttons unchanged, 500-char unbroken text at 320px without overflow. **40/40 passed.**
- Tab order on desktop: 25 stops, all visible and outside the inert drawer.
- Unit tests: `tests/viewport.test.ts` (8 cases) pass. 61/62 total in the sandbox; the one failure is `message-content.test.ts`, which needs the `marked` package (not installed here), unrelated to this phase.

## Known limitations
- The on-screen keyboard was **simulated** by resizing the viewport; real iOS Safari / Android devices were not available. Please test once on a real phone.
- Theme toggle buttons are 36×40px on touch (not 44) to keep the page title readable on 320px screens.
- Suggestions are hidden on landscape phones to save space; the lightbulb toggle logic is unchanged.
- If the keyboard is already open at page load, it is detected only after the next viewport change.
