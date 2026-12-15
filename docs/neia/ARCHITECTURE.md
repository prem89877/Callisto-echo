# NEIA — Core Architecture (Prompt 1/5)

Frame management, context IR, visual evidence and reconciliation: [PROMPT2_SPEC.md](PROMPT2_SPEC.md).

Status words used here: **implemented** (in `neia/`), **specified** (design only).

## Fixed decisions
Local browser · dedicated profile · stock Chrome + CDP · TypeScript browser layer · Python
orchestration · Rust/WASM deferred · no Chromium fork · cloud browser deferred.

## Three layers
```mermaid
flowchart TB
  subgraph C["C. Agent intelligence (Python) - specified"]
    P[Intent, planning, disambiguation, approval]
  end
  subgraph B["B. Perception and interaction"]
    D[DOM + Shadow + AX extraction - implemented]
    K[Compact context + wire contract - implemented]
    X[Actions, verification, recovery - implemented: PROMPT3_SPEC.md]
  end
  subgraph A["A. Browser infrastructure - implemented"]
    L[Lifecycle + profile] --> T[CDP pipe + targets + events]
  end
  C -->|PerceptionPort / ApprovalPort| B
  B --> A
  A -->|--remote-debugging-pipe| Chrome[(Stock Chrome)]
  K -->|NEIAPageSnapshot| AISL[AISL scan] --> C
```
Layers A and B are deterministic; no model call happens in them.

## Modules and dependencies
| Module | Responsibility | Depends on |
|---|---|---|
| `infra/profile` | Profile manager | Node fs |
| `infra/launcher` | Chrome process, flags | `cdp/connection` |
| `cdp/connection` | CDP controller: pipe framing, ids, timeouts, events | — |
| `infra/targets` | Tabs, OOPIFs, workers, injection, network metadata | connection, bootstrap |
| `infra/session` | Lifecycle, navigation, windows, inspection entry | all of infra, perception |
| `shadow/bootstrap`, `shadow/registry` | Hook and private-registry reader | connection |
| `perception/inspect`, `context` | Extraction, reconciliation, contracts | registry |

No runtime npm or pip dependencies. Requires Node 22.6+ and Chrome.

## Lifecycle
```mermaid
stateDiagram-v2
  [*] --> idle
  idle --> starting
  starting --> running
  starting --> stopped: failure (lock released)
  running --> stopping --> stopped
  running --> crashed: process exit (lock released)
  stopped --> starting
  crashed --> starting
```
Stop sends `Browser.close` (so storage is flushed), then kills after 5 s.

## Dedicated profile
- `~/.callisto-echo/profiles/<userId>/<profileId>`, mode 0700 (Windows: user ACL).
- Personal Chrome/Chromium paths, symlinked dirs, unmarked non-empty dirs: refused.
- PID lock file: single instance; stale locks of dead processes are removed.
- Sessions persist in the profile. `clearSite()` = one origin logout; `ProfileManager.wipe()` = all
  local state. No third-party passwords are stored; users log in manually.
- CDP uses a pipe: no TCP port. Debugging-port and security-disabling flags are rejected.
- **Not implemented** (required by `docs/aasf/P2_LOCAL_BROWSER_SECURITY_SPEC.md` §3): wrapped
  data keys, app-level encryption, idle unlock, server metadata sync (`browser-profiles` API).

## CDP controller
| Purpose | Methods |
|---|---|
| Targets | `Target.setAutoAttach` (flat, wait-for-debugger), `createTarget`, `closeTarget`, `activateTarget` |
| Injection | `Page.addScriptToEvaluateOnNewDocument` (`runImmediately`), `Runtime.runIfWaitingForDebugger` |
| Inspection | `DOM.getDocument` (`pierce`), `DOM.describeNode`, `DOM.resolveNode`, `Accessibility.getFullAXTree` |
| Hook read | `Runtime.callFunctionOn`, `Runtime.getProperties` (`[[Scopes]]`) |
| Events | `Page.lifecycleEvent`, `Network.*` (metadata only, redacted URLs, last 500) |

`DOM.requestChildNodes` is not used: it answers through events, while `describeNode` with a
depth returns the subtree directly. `describeNode` is used only for subtrees `getDocument` left out.

## Early injection
```mermaid
sequenceDiagram
  participant N as NEIA
  participant C as Chrome
  participant P as New page / OOPIF
  C->>P: create target (paused)
  C-->>N: Target.attachedToTarget
  N->>C: Page.enable, addScriptToEvaluateOnNewDocument, setAutoAttach
  N->>C: Runtime.runIfWaitingForDebugger
  C->>P: run hook, then page scripts
  N->>C: Page.navigate
```
The only delay is the pause while these queued commands run. No polling of page load.
(Attach to a new tab is awaited with a 20 ms loop on NEIA's own target table.)

## Hybrid Shadow DOM inspection
1. **CDP first**: `pierce: true` gives a *serialized* tree, including closed and declarative roots.
   `DOM.resolveNode` can additionally turn such a node into a live JS reference.
2. **Early hook**: keeps *live references* for roots created by `attachShadow()`.
3. **Reconciliation**: captured root's `backendNodeId` must match CDP's (`referenceMismatch`).
4. **Fallback**: if CDP detects a root but returns no children, text is read through the captured
   reference; otherwise the state is `detected_not_inspectable`.

So the hook is a safety net, not the only route into closed roots.

## Hook integrity
Checked per frame at each inspection (not continuously):

| Signal | Meaning |
|---|---|
| `installed` | wrapper present; `captured` / `failures` counters |
| `late` | installed into an already-loaded, non-empty document (heuristic) |
| `tampered` | `attachShadow` no longer carries the wrapper marker |
| `unavailable` | could not be read, or injection failed |
| `hookMiss` | CDP shows a root the hook lacks (declarative, parser, pre-hook, tampered) |

Duplicate installation is blocked by the marker. The registry is closure-private with a `WeakMap`
and no page global, but the hook runs in the main world: a page can detect it
(`Function.prototype.toString`), replace it, or forge the marker. It is not a security boundary.

## Inspection states
`states[]` per host: `js_reference_captured`, `cdp_serialized`, `alternative_detected`,
`detected_not_inspectable`, `not_detected`, `uncertain`. Evidence is additive and never merged.
`alternative_detected` and `not_detected` are reserved: nothing emits them yet, because there is
no single-host query or non-CDP discovery path in this stage.

## Contracts
- TypeScript: `neia/src/types.ts`. JSON Schema: `neia/contracts/page-snapshot.schema.json`.
- Python: `toWire()` yields the fields of `NEIAPageSnapshot`. All text is untrusted and must
  go through `AISLNEIAAdapter.scan_snapshot`. Transport: see BRIDGE.md.
- Provenance (snapshot 1.1, context IR/delta 1.1): one record per (frame, content kind); the wire
  `segments` cover `raw_content` exactly. Missing or invalid provenance rejects a NEIA capture.
  `visible_text` means a DOM text node and can include hidden text.
- Element `ref` is valid only until the document changes (identity management: Prompt 2+).
- Input values and user-agent shadow roots are excluded. Page text itself (including
  contenteditable and hidden text) is included and may be sensitive.

## Errors
`PROFILE_UNSAFE`, `PROFILE_LOCKED`, `LAUNCH_FAILED`, `CDP_ERROR`, `CDP_TIMEOUT`, `CDP_CLOSED`,
`NAVIGATION_FAILED`, `TARGET_NOT_FOUND`. Partial failures go to `limitations[]` / `truncated`
(caps: 500 elements, 100 000 text characters, 200 subtree refetches).

## Limitations
- Roots created before the hook cannot be captured by it.
- Main world only; other extensions' isolated worlds are not covered.
- A root missing from CDP's tree altogether is not discovered from the hook registry (a `WeakMap`
  cannot be enumerated).
- Workers are resumed but not inspected. Navigation allows only http(s) and `about:blank`; there is
  no SSRF / private-network policy yet (needed before agent-driven navigation).
- Reading `[[Scopes]]` relies on a V8 DevTools detail that may change between Chrome versions.

## Tests
`npm run test:neia`. Unit: profile safety and lock, flag policy, CDP correlation/timeout, URL
redaction, hook semantics in a fake realm, Python/JSON contract match. Integration (real
Chromium): open/closed/nested/declarative/same-origin/cross-site roots, tamper fallback, secret
exclusion, cookie persistence and clearing, lock safety, network metadata, navigation policy.
Still to write: popups, tab close/activate, window bounds, crash recovery, injection failure,
truncation and captured-reference fallback paths, Windows/macOS.

## Acceptance criteria
1. Chrome starts only with a dedicated, private, locked profile and no debugging port.
2. Closed, nested and cross-site roots appear in the snapshot.
3. `attachShadow` keeps its return and exception behaviour; no page global is added.
4. A replaced hook is reported and CDP inspection still works.
5. No input value or URL query reaches the snapshot.
6. Tests, typecheck and lint pass with stock Chrome on each supported OS (**not yet verified**).
