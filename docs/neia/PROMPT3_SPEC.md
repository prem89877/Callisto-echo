# NEIA Prompt 3/5 — Element intelligence, actions, verification, recovery

Code: `neia/src/actions/`. Entry point: `session.actions.execute(request)`. No model calls.
Builds on the Prompt 2 IR; **there is no second element registry**.

## Sequence
```mermaid
sequenceDiagram
  participant P as Python planner
  participant A as ActionEngine
  participant C as ContextEngine
  participant U as ApprovalPort
  participant B as Chrome
  P->>A: ActionRequest
  alt query target
    A->>C: capture (INSPECT)
  else elementId target
    A->>C: reconcile one element
  end
  A->>A: resolve, confidence, risk, preconditions (PLAN)
  opt consequential
    A->>U: approve
    A->>C: capture again, element must be unchanged
  end
  A->>B: scroll, hit test, observe, input (ACT)
  A->>B: criterion, state, mutations, network, dialogs (VERIFY)
  alt safe to retry
    A->>C: re-inspect, one retry (RECOVER)
  end
  A-->>P: ActionResult
```

## Identity and resolution
- Reference: `frameId:generation:backendNodeId`. Never trusted without a generation check.
- Semantic identity (role, tag, name, context) re-resolves a reference that went stale, only if it
  is still in the last capture. An unknown id returns `stale_reference`.
- A renamed or re-roled element is `layout_changed`; it is never substituted.

## Disambiguation
1. All query constraints (role, tag, frame, name, context) must match.
2. Several matches: take the only visible and enabled one.
3. Otherwise `ambiguous_target` with up to 8 candidates. Position is used only via `nth`.

## Confidence (identity only; ordinal, not a probability)
| Level | Condition |
|---|---|
| low | visibility unknown; or (not a live reference) truncated / partial inspection / no name |
| medium | re-resolved, partial name, `nth`, name not from AX or label, absent from AX tree |
| high | none of the above |

Low: ask the user. Consequential actions require **high** and approval.
Outcome confidence is separate and is the action `state`.

## Operations
| Kind | Precondition | Method | Success criterion |
|---|---|---|---|
| click | visible, enabled, hit test = target | CDP mouse on page session | `expect`, or checked flip |
| fill / type | editable, not secret, focus lands | focus + `Input.insertText` | field equals / ends with text |
| select | `<select>`, options exist | set + input/change events | selection equals request |
| press | target focused (Enter/Space need a target) | CDP key events | `expect`, or checked flip |
| scroll | — | scrollIntoView / wheel | in view / offset changed |
| navigate | URL policy | `Page.navigate` + load | HTTP < 400 and final URL; `expect` |
| wait | — | poll 100 ms | `expect` |
| dialog | dialog open | `Page.handleJavaScriptDialog` | handled |
| new_tab / switch_tab / close_tab | URL policy / tab exists | Target domain | tab present / activated / gone |

Default timeouts: verification 5 s, navigation 30 s, one CDP call 15 s.

## Action state
| State | Meaning |
|---|---|
| dispatched | input sent, not yet verified (transient) |
| completed | an effect was seen; success not proven |
| verified | the criterion was met and was not already true before |
| failed | did not take effect |
| uncertain | unknown; never retried, escalate to a human |

A verified consequential click proves only the on-page criterion, **not** a server-side
transaction, payment or booking.

## Safety rules
- Consequential: form submit (structural), or activation of an element whose name matches the
  risk word list, or Enter/Space without a probed target. Callers can raise the class only.
- No approval port means consequential actions are never sent.
- Typing into password, OTP, CVV, card or PIN fields is refused.
- A dispatched request id is never dispatched again.
- Navigation: http(s) only, no URL credentials, literal private/loopback hosts blocked.

## Errors and recovery
Codes: `neia/contracts/action-result.schema.json`. Strategies: `actions/recovery.ts`.

| Group | Codes | Recovery |
|---|---|---|
| Transient, before input | occluded, not_interactable, element_not_found, timeout, frame_detached, incomplete_context, oopif_unavailable, cdp_failed | one re-inspection and retry |
| After input | verification_failed, timeout, navigation_failed | retry only fill, select, navigate, wait; never if consequential |
| Meaning changed | ambiguous_target, stale_reference, layout_changed, low_confidence, dom_ax_mismatch | clarify |
| Policy | approval_*, sensitive_field, navigation_blocked, duplicate_request | no retry |
| Environment | unexpected_dialog, shadow_not_inspectable, injection_failed | human |

`click_failed`, `network_failed` and `interception_failed` are reserved: today
click errors surface as `cdp_failed` / `timeout` and network failures as evidence or
`navigation_failed`.

`dom_ax_mismatch` is raised when the element carries a `label_text_mismatch` warning (visible text
and accessible name disagree); nothing is dispatched and the caller must clarify.
`injection_failed` is also raised for consequential actions, and for anything inside a closed
shadow root, in a frame whose hook is `tampered` or `after_load`.
A request may carry `visualEvidence`; a screenshot of an older document, older than 2 s, or of a
different element is refused with `stale_reference` before dispatch.

## Observation
- Mutations: one observer per action on the target's root and document, then disconnected.
- Frames and navigation: Prompt 2 `FrameManager` generations. Dialogs: CDP dialog events.
- Network: metadata only (no headers, cookies, bodies). Query, fragment, credentials and long
  token-like path segments are redacted. In memory, last 500 entries, never written to disk.

## Contracts
TypeScript: `actions/types.ts`. JSON schema: `contracts/action-result.schema.json`.
Python: `backend/app/neia/actions.py` (`NEIAActionPort`, `build_request`, `parse_result`).

## Performance method
| Metric | How |
|---|---|
| Action latency, verify latency, captures | `ActionResult.timings` |
| Extraction latency | `ContextIR.timings.extractMs` |
| Context size | byte length of `wire.compact_ir` with and without `query` |
| LLM input tokens, vision calls | at the model gateway (NEIA makes none) |
| Screenshots | count of `context.screenshot` calls (actions take none) |
| Page-load regression, memory | A/B with hook off/on: `loadEventEnd`, `Performance.getMetrics` |

## Tests
`neia/tests/actions.unit.test.ts`, `actions.browser.test.ts`, `backend/tests/test_neia_actions.py`.

## Acceptance criteria
- [x] Equal matches never acted on. [x] Stale/renamed references never clicked.
- [x] No consequential dispatch without approval; page change after approval cancels it.
- [x] Dispatch and verification reported separately. [x] No repeat of a dispatched id.
- [x] Secret fields refused. [x] Closed shadow and OOPIF actions work in Chromium.
- [x] CI green on stock Chrome. [ ] Real-site manual checks. [x] TS↔Python local bridge. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
