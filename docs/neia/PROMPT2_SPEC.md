# NEIA Prompt 2/5 — Frame manager, OOPIF and context engine

Continues `ARCHITECTURE.md`; Prompt 1 decisions and the `neia.page-snapshot/1` contract are unchanged.

## 1. Modules
| Module | Responsibility |
|---|---|
| `frames/manager` | Frame identity, lifecycle, execution context, generation, injection status |
| `context/extract` | One inspection pass per process, merged into the IR |
| `context/accessibility` | AX node to DOM `backendNodeId` mapping, state extraction |
| `context/relationships` | Label, form, dialog, navigation, card, table, heading, shadow hosts |
| `context/geometry` | Bounds and OOPIF coordinate composition |
| `context/visual` | On-demand crop, hit test, freshness |
| `context/reconcile` | Single-element re-inspection |
| `context/diff`, `select`, `engine` | Deltas, task selection, debug view, facade (`session.context`) |

Frame management lives in the browser layer. AI orchestration stays in Python and receives data only.

## 2. Target attachment and OOPIF lifecycle
`Target.setAutoAttach {autoAttach, waitForDebuggerOnStart, flatten}` is set on the browser and on every
page and iframe session, so attachment recurses to any depth.

### New OOPIF
```mermaid
sequenceDiagram
  participant C as Chrome
  participant N as NEIA
  C-->>N: Target.attachedToTarget (waitingForDebugger=true)
  N->>C: Page.enable, addScriptToEvaluateOnNewDocument(runImmediately)
  N->>C: lifecycle events, Network.enable, setAutoAttach, Runtime.enable
  N->>C: Runtime.runIfWaitingForDebugger
  N->>C: Page.getFrameTree (seed frames)
  Note over N: status = registered_unverified
  N->>C: at capture: read the hook
  Note over N: pre_script_verified, or tampered / after_load
```
### Existing OOPIF
```mermaid
sequenceDiagram
  participant C as Chrome
  participant N as NEIA
  C-->>N: Target.attachedToTarget (waitingForDebugger=false)
  N->>C: same registration
  N->>C: Page.getFrameTree
  Note over N: current document = after_load, capability cdp_only
  Note over N: only the next document can become pre_script_verified
```
### Process swap and detach
```mermaid
stateDiagram-v2
  [*] --> attached: frameAttached / frameNavigated
  attached --> loading --> ready
  ready --> swapping: frameDetached(swap)
  swapping --> attached: new session owns the frameId
  ready --> [*]: frameDetached(remove) or session detach
```
A swap may also move an OOPIF back into its parent's process; the parent's `frameNavigated` re-owns it.

**Protocol compatibility.** Requires flat sessions, `runImmediately`, and the experimental
`Accessibility`, `DOMSnapshot` and `DOM.getFrameOwner` APIs. Verified only on Chrome for Testing 158.

## 3. Frame identity
`frameId, parentFrameId, url (redacted), targetId, sessionId*, executionContextId*, generation,
lifecycle, isOopif, injection, capability, inspection` (`*` internal, never serialized).

- `generation` increases with each new loader and never repeats for a `frameId`.
- `injection`: `pre_script_verified | registered_unverified | after_load | tampered | failed`.
- `capability`: `full` (CDP + verified hook), `cdp_only`, `unavailable`.
- Parentage comes from the parent's DOM (`iframe.frameId`), so it also works across processes.

## 4. Cross-origin inspection and coordinates
Each process is inspected through its own CDP session; parent-page JavaScript is never used to read
a child. Same-process frames already report local-root coordinates. For OOPIFs the content box of the
owner `iframe` (`DOM.getFrameOwner`, `DOM.getBoxModel`) is added at each process boundary. Only
translation is supported: a scaled, rotated or skewed iframe yields `bounds: null` and
`frame_transform_unavailable`.

## 5. Context engine
Inputs: one `DOM.getDocument(pierce)`, per-frame `Accessibility.getFullAXTree`, one
`DOMSnapshot.captureSnapshot` per process (visibility), `DOM.getContentQuads` for listed elements,
and the Prompt 1 hook registry. No continuous visualization and no relationship graph.

Only interactive elements are listed (max 500), each with just the context that disambiguates it.
`capture(tab, { query })` sends only matching elements (score of at least half the best, max 10),
their frames and ancestors. `ambiguous: true` means the top two tie: ask the user. Scoring is lexical.
`renderDebug(ir)` gives the engineering view (frames, shadow depth, context, warnings).

## 6. Accessibility engine
Role, name, description, placeholder and disabled/checked/selected/expanded/focused/required/readonly
states. Parent relationships are expressed by `context`. Name priority: AX, associated `label`,
attribute, visible text. `value` is copied only for slider, progressbar, meter and scrollbar; other
widgets report `hasValue`. Warnings: `missing_accessible_name`, `label_text_mismatch` (buttons and
links), `ax_missing`, `ax_unavailable`. Selectors and XPath are never used as identity.

## 7. Visual grounding
Order: AX + DOMSnapshot, targeted DOM, boxes + hit test, cropped screenshot, vision model (not wired).
`screenshot(tab, id, { scroll })` is explicit only; scrolling happens only when requested. Evidence
records time, viewport, scroll, scale factor, frame, generation, crop, element id and hit test. The hit
test runs in the element's process and then in every parent against the owner `iframe`. Evidence is
stale after 2 s or a new document (`isFresh`). Password fields are refused. A crop can still contain
other sensitive pixels, and images are **not** scanned by AISL: do not send them to a model without a
separate policy. Visual similarity is not proof of meaning.

## 8. Reconciliation
`reconcile(tab, id)` re-reads one element and returns:

| Result | Meaning | Retry |
|---|---|---|
| `current` | unchanged | safe |
| `changed` (layout only) | moved or resized | safe if visible |
| `changed` (role or name) | may be a different control | no, ask the user |
| `changed` (states, visibility) | state moved on | no, re-plan |
| `missing` | removed from the document | no, capture again |
| `stale_document` | frame navigated, swapped or removed | no, capture again |

## 9. IR and incremental protocol
Schemas: `neia/contracts/context-ir.schema.json`, `context-delta.schema.json`. TypeScript:
`context/ir.ts`. Python: `backend/app/neia/context_ir.py`.

- Element id `frameId:generation:backendNodeId`; a navigation invalidates all ids of that frame.
- Deltas carry `baseRevision` and `revision`, upserts and removals. Apply atomically and in order.
  On a revision gap, discard and request a full snapshot.
- Nullable fields are explicit `null`; optional keys exist only inside `states` and `context`.
- Compatibility: minor versions only add fields; a major change renames the version string.
- Deltas describe the **full** IR. A consumer of a query-filtered view must not apply them to it.

## 10. Python contract
`capture()` returns `wire` with the existing `NEIAPageSnapshot` fields, so
`AISLNEIAAdapter.scan_snapshot` works unchanged; `compact_ir` holds the IR. Scan first, then
`parse_ir`. A delta must be scanned the same way before model use. The process transport is not built.

## 11. Failure handling
| Failure | Behaviour |
|---|---|
| OOPIF not inspectable | `reconciliation: partial`, `frame_not_inspectable`, its references are dropped |
| Main page not inspectable | `NeiaError CDP_ERROR` |
| Registration failed | `injection: failed`, CDP inspection only |
| AX unavailable | DOM names, `ax_unavailable` |
| Frame navigates during capture | skipped, `partial` |
| Caps reached | `truncated: true` |
| Unknown element id | `TARGET_NOT_FOUND` |

## 12. Test cases and acceptance criteria
| Criterion | Test |
|---|---|
| Existing OOPIF never claims pre-script injection | `context.unit` frame manager |
| Identity survives OOPIF/in-process swaps | `context.unit`, `context.browser` |
| New OOPIF is `pre_script_verified` | `context.browser` |
| Duplicate names are ambiguous; cards disambiguate | `context.browser` |
| No typed or password values in the IR | `context.unit`, `context.browser` |
| OOPIF bounds, parent hit test, occlusion | `context.browser` |
| Changed or removed target is not retried | `context.browser` |
| Delta applies to the same element set; gaps rejected | both TS suites, `test_neia_context_ir.py` |
| Stale evidence rejected; transforms unsupported | `context.unit` |
