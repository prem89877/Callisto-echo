# CALLISTO ECHO — NATIVE AGENTIC BROWSER
# NEIA Architecture Specification V1

**Document status:** Architecture baseline and engineering specification  
**Version:** 1.0  
**Scope:** Local Browser MVP on Stock Chrome + Chrome DevTools Protocol (CDP)  
**Implementation status:** This document describes a mixture of existing code, proposed contracts, and validation work. It does not certify runtime behavior.  
**Normative language:** MUST/SHOULD/MAY indicate engineering requirements, not claims about current implementation.

---

## Status and evidence convention

Every material statement about project state uses one of these labels:

- **Implemented in repository:** corresponding source exists in `neia/` or `backend/app/neia/`. This does not mean it has passed a test in this review.
- **Specified:** this document defines intended behavior or an interface; code may be partial or absent.
- **Validation required:** behavior must be demonstrated by an automated test or repeatable manual procedure.
- **Experimental / optional:** not required for the Local Browser MVP and must not become a dependency without measured justification.

No benchmark result is asserted here. Source was checked against `callisto-echo.zip` and `npm run test:neia` was run (Node v22.23.5, exit 0); browser suites were skipped (no Chrome), and typecheck, build and benchmarks were not run.

## 1. Executive Architecture Overview

NEIA (Native Execution and Inspection Architecture) is the browser infrastructure layer for CALLISTO ECHO. It owns browser lifecycle, CDP transport, target/frame tracking, inspection, compact context construction, element identity, action dispatch, verification evidence, and recovery classification. It is not the AI planner and is not the policy authority.

The Local Browser MVP is fixed around **Stock Chrome + CDP + a dedicated local browser profile** [**Implemented in repository**: `neia/src/infra/launcher.ts`, `neia/src/infra/profile.ts`]. Inspection is **CDP-first** [**Implemented in repository**: `neia/src/perception/inspect.ts`]. `DOM.getDocument` (with `depth: -1, pierce: true`, falling back to `depth: 1, pierce: true` and incremental `DOM.describeNode` calls) provides the primary structural DOM and shadow-root tree, while `Accessibility.getFullAXTree` provides semantic roles, names, and states, and `DOMSnapshot.captureSnapshot` (`computedStyles: ["visibility", "opacity"]`) is used specifically for element visibility [**Implemented in repository**: `neia/src/perception/inspect.ts`, `neia/src/context/extract.ts`]. A lightweight `attachShadow` hook installed with `Page.addScriptToEvaluateOnNewDocument(..., runImmediately: true)` serves as a supporting source of live `ShadowRoot` object references for cases where CDP detects a shadow root without serializing its children [**Implemented in repository**: `neia/src/infra/targets.ts`, `neia/src/shadow/bootstrap.ts`, `neia/src/perception/inspect.ts`]. Neither CDP piercing nor the hook constitutes a universal closed-root guarantee across all targets and Chrome versions [**Specified** / **Validation required**].

### 1.1 Final recommended design

1. Launch or connect to a supported local Chrome instance using a dedicated, explicitly selected profile directory.
2. Connect through Chrome's dedicated `--remote-debugging-pipe` transport for the Local Browser MVP; do not open a TCP debugging port or expose a WebSocket endpoint.
3. Discover browser targets and recursively attach to related page/frame targets; track CDP `sessionId`, target ID, frame ID, loader ID, and process/session ownership separately.
4. Install a small, main-world `attachShadow` observer with `Page.addScriptToEvaluateOnNewDocument` (`runImmediately: true`) on each page/iframe target [**Implemented in repository**: `neia/src/infra/targets.ts`, `neia/src/shadow/bootstrap.ts`]. Do not pause page loading merely to gain inspection time; keep the `waitForDebuggerOnStart` setup pause strictly bounded.
5. Inspect with CDP first: `DOM.getDocument` (`pierce: true`) + `DOM.describeNode` for primary DOM/shadow structure, `Accessibility.getFullAXTree` for semantic metadata, `DOMSnapshot.captureSnapshot` (`visibility`, `opacity`) for visibility, and `DOM.getContentQuads` / `DOM.getNodeForLocation` for geometry and hit-testing [**Implemented in repository**: `neia/src/perception/inspect.ts`, `neia/src/context/extract.ts`, `neia/src/context/visual.ts`].
6. Use the hook's private `WeakMap` root references (`vault`) as supporting fallback evidence (e.g., `readCaptured()` when CDP reports a shadow root without serialized children) and for cross-checking against CDP (`referenceMismatch`) [**Implemented in repository**: `neia/src/perception/inspect.ts`, `neia/src/shadow/registry.ts`]. Report hook status and coverage gaps explicitly.
7. Build a compact, versioned Context IR. Keep full IR locally; send only task-relevant elements, short visible labels, relationships, provenance, and warnings across the model boundary.
8. Resolve an action target against a fresh inspection. Require uniqueness and current identity; reject stale or ambiguous references.
9. Route consequential authorization through AASF, website capabilities through CIMS, prompt-injection signals through AISL, and outcome interpretation through IARE. NEIA enforces local execution guardrails but does not replace those authorities.
10. Verify each action from fresh browser evidence. If dispatch occurred but outcome cannot be established, return `uncertain` and hand off; never blindly repeat an irreversible action.

### 1.2 What Stock Chrome + CDP can guarantee

**Can provide, subject to target/session availability and permissions:**
- Protocol-level access to attached page and iframe targets and supported DOM, Runtime, Page, Accessibility, DOMSnapshot, Network, and Input domains [**Implemented in repository**].
- Structural DOM traversal via `DOM.getDocument({ pierce: true })` and `DOM.describeNode({ pierce: true })`, which at the CDP debugging boundary can expose open, closed, and declarative closed shadow roots inside attached, inspectable documents without requiring a JS hook [**Implemented in repository** in `neia/src/perception/inspect.ts`; **Validation required** against live Chrome via `neia/tests/browser.test.ts`].
- Flattened visibility/style snapshots via `DOMSnapshot.captureSnapshot` (`visibility`, `opacity`) [**Implemented in repository**: `neia/src/context/extract.ts`], with broader layout/style snapshot fields **Specified** for future use.
- Preload and immediate script evaluation via `Page.addScriptToEvaluateOnNewDocument` with `runImmediately: true` [**Implemented in repository**: `neia/src/infra/targets.ts`].
- Target attachment and frame lifecycle events, including OOPIF targets when Chrome exposes them through `Target.setAutoAttach` [**Implemented in repository**: `neia/src/infra/targets.ts`, `neia/src/frames/manager.ts`].
- Element-clipped screenshots and layout geometry (`DOM.getContentQuads`, `Page.captureScreenshot`) [**Implemented in repository**: `neia/src/context/visual.ts`].

**Cannot guarantee:**
- Universal access to every closed Shadow DOM root across all target states, Chrome versions, or unattached/non-inspectable frames (when CDP detects a root without `children` and no valid hook reference exists, NEIA records `detected_not_inspectable`) [**Implemented in repository**; **Validation required**].
- That `element.shadowRoot` exposes a closed root in page JavaScript (it returns `null`).
- That the `attachShadow` hook runs before every site script in already-loaded documents (`late` / `after_load`) or captures roots created prior to installation or via declarative HTML parsing (`declarative_or_prehook`).
- That main-frame injection covers child frames or OOPIFs (each target/session must be prepared independently).
- That accessibility metadata is complete, accurate, or sufficient for every custom widget.
- That a page will not detect or replace a main-world `attachShadow` wrapper (`tampered`).
- That DOM state alone proves a server-side transaction completed.
- That CAPTCHA, anti-bot, authentication, or other browser security boundaries can or should be bypassed.

### 1.3 MVP boundary

The MVP remains local and user-controlled. Cloud Browser compatibility is a future adapter, not a reason to redesign the Local Browser profile decision. A custom Chromium/Blink fork, C++ instrumentation, or Rust/WASM browser instrumentation is excluded until a measured requirement cannot be met by Stock Chrome + CDP and the incremental benefit outweighs security, update, and maintenance costs.

## 2. Finalized Architectural Decisions and Constraints

| Decision | V1 position | Status |
|---|---|---|
| Browser runtime | Stock Chrome | Finalized |
| Deployment | Local Browser MVP | Finalized |
| Profile | Dedicated NEIA-owned profile directory; never reuse the user's daily profile by default | Finalized |
| Inspection priority | CDP-first | Finalized |
| Shadow strategy | CDP `DOM.getDocument` / `DOM.describeNode` (`pierce: true`) primary; early `attachShadow` hook (`runImmediately: true`) supporting reference/fallback source | Finalized (**Implemented in repository**) |
| Closed roots | CDP `pierce: true` can expose closed and declarative closed roots in attached inspectable documents; hook supplements non-serialized roots; no universal guarantee across unattached/non-inspectable cases | Finalized (**Implemented in repository**; **Validation required**) |
| Frames | Explicit frame and OOPIF lifecycle/session ownership | Required |
| Context | Lightweight task-specific Context IR; full raw DOM stays local | Finalized |
| Visual evidence | On-demand, element/region crop; no automatic full-page screenshot | Finalized |
| Actions | Inspect → Plan → Act → Verify → Recover | Finalized |
| Authorization | AASF only authority for consequential actions; CIMS capability decision retained | Finalized |
| Prompt injection | AISL owns detection; NEIA preserves provenance and does not duplicate detection | Finalized |
| Outcome interpretation | IARE owns interpretation; NEIA supplies evidence | Finalized |
| Chromium fork | Excluded from MVP | Finalized |
| Benchmarks | Must be measured; no invented baselines | Required |

### 2.1 Explicit non-goals

- General-purpose web crawler or full browser recorder.
- Arbitrary access to closed roots or protected browser internals.
- CAPTCHA solving, anti-bot evasion, credential harvesting, or authentication bypass.
- Continuous full-page DOM serialization or a continuously maintained visualization graph.
- Sending raw HTML, cookies, local storage, form values, request bodies, or full screenshots to an LLM by default.
- Replacing Chrome's security model or changing site behavior to make inspection easier.
- Allowing NEIA to approve its own high-impact actions.

## 3. System Architecture and Component Boundaries

### 3.1 Three-layer responsibility model

```mermaid
flowchart TB
  subgraph L1["Layer 1 — Browser infrastructure (NEIA)"]
    LC["Browser lifecycle / profile"]
    CDP["CDP controller + sessions"]
    TF["Target + frame managers"]
    INJ["Injection + shadow observer"]
    INS["DOM / AX / DOMSnapshot inspection"]
    CTX["Context IR + reconciliation"]
    ID["Element identity + visual grounding"]
    ACT["Action + verification + recovery"]
    NET["Network observation + redaction"]
  end
  subgraph L2["Layer 2 — AI orchestration"]
    ORCH["Planner / orchestrator"]
    IARE["IARE — interpretation of evidence"]
    BR["Versioned JSON/IR bridge"]
  end
  subgraph L3["Layer 3 — Security and authorization authorities"]
    AISL["AISL — prompt-injection detection"]
    AASF["AASF — action authorization"]
    CIMS["CIMS — website capability / permission"]
    HUMAN["Human approval / handoff"]
  end
  LC --> CDP --> TF --> INJ --> INS --> CTX --> ID --> ACT
  NET --> CTX
  CTX <--> BR <--> ORCH
  ACT --> BR
  BR --> IARE
  CTX --> AISL
  ACT --> AASF
  ACT --> CIMS
  AASF --> HUMAN
```

### 3.2 Component ownership

- **NEIA:** browser process/profile, CDP sessions, targets/frames, extraction, evidence provenance, identity, dispatch safety, verification observations, retries and recovery states.
- **AI orchestration:** task decomposition, intent interpretation, action-plan generation, context selection requests, and user-facing explanation. It must treat page-derived content as untrusted.
- **Security authorities:** AISL classifies hostile/instruction-like page content; AASF authorizes consequential actions; CIMS decides provider/site capabilities; human handoff handles steps that require the user; IARE interprets action/evidence outcomes. These responsibilities remain distinct.

### 3.3 Runtime flow

```mermaid
sequenceDiagram
  participant User
  participant Orchestrator
  participant NEIA
  participant Chrome
  participant AISL
  participant AASF
  participant CIMS
  User->>Orchestrator: Task
  Orchestrator->>NEIA: inspect request
  NEIA->>Chrome: CDP DOM / AX / visibility / geometry
  Chrome-->>NEIA: evidence + frame metadata
  NEIA-->>Orchestrator: compact Context IR + provenance
  Orchestrator->>AISL: page-derived text with provenance
  AISL-->>Orchestrator: risk signals
  Orchestrator->>NEIA: proposed action request
  NEIA->>CIMS: capability check
  NEIA->>AASF: authorization request (when consequential)
  AASF-->>NEIA: scoped approval receipt or denial
  NEIA->>Chrome: dispatch once
  Chrome-->>NEIA: fresh post-action evidence
  NEIA-->>Orchestrator: verified / failed / uncertain result
```

### 3.4 Integration boundaries

- NEIA bridge messages are schema-validated at ingress and egress.
- Browser-originated strings are untrusted regardless of whether they came from AX, DOM, screenshot OCR, title, URL, or network metadata.
- A browser session owns target/session lifecycle. Context and action engines must not independently attach or detach targets.
- The bridge does not accept raw CDP commands from model-generated plans.
- The action engine accepts typed action requests, not arbitrary JavaScript execution.
- The security authorities receive only the minimum information needed for their decision.

## 4. Local Browser Lifecycle and Dedicated Profile Management

### 4.1 Lifecycle states

Implemented `LifecycleState` (`neia/src/types.ts`, `neia/src/infra/session.ts`): `idle` → `starting` → `running` → `stopping` → `stopped` (or `crashed`). Local handoff is gated via `ActionGate` / `LocalBrowserHandoff` (`idle`, `paused`, `waiting_for_human`, `verifying`, `resumed`, `failed`) without silently restarting the browser.

### 4.2 Profile rules

- Use a dedicated profile directory under a NEIA-controlled data root (`~/.callisto-echo/profiles/<userId>/<profileId>`) with restrictive filesystem permissions (`0o700` on POSIX).
- Do not point Chrome at the user's normal profile or copy its cookies/session databases (`personalProfileDirs()` guard).
- Do not log profile paths if they reveal usernames or sensitive filesystem structure; redact them in diagnostics.
- Profile lock files (`neia.lock`) and singleton state must be respected. Clear a lock only when `process.kill(pid, 0)` throws `ESRCH`; never force-clear live or unreadable locks.
- The user must be able to inspect, clear (`clearSite`), or remove (`wipe`) the dedicated profile through documented controls.
- Profile encryption at rest is OS/account dependent; do not claim application-level encryption unless implemented and tested.
- A profile reset (`wipe()`) is destructive and requires explicit user confirmation and a stopped browser.

### 4.3 Browser launch sequence

1. Validate Chrome executable (`findChrome`) and profile path (`ProfileManager`).
2. Create/verify profile directory with owner-only permissions (`0o700`) and `.neia-profile.json` ownership marker.
3. Acquire the dedicated profile PID lease (`neia.lock` with `wx`) before launch.
4. Launch Chrome with `--remote-debugging-pipe` and `--user-data-dir=<profileDir>`; forbid `--remote-debugging-port`, `--remote-debugging-address`, `--remote-allow-origins`, `--disable-web-security`, `--ignore-certificate-errors`, and unflagged `--no-sandbox`.
5. Bind child stdio fds 3/4 via `pipeTransport` to `CdpConnection` and confirm readiness with `Browser.getVersion`.
6. Initialize `TargetManager` discovery/auto-attach and `DownloadGuard` deny policy before marking the session `running`.
7. Attach `page` and `iframe` targets, register preload scripts, and wire `ActionEngine` + `LocalHandoff`.
8. On shutdown, stop handoff/downloads, send `Browser.close` (with 5 s `SIGKILL` fallback), close CDP, and release the profile lease.

### 4.4 Failure handling

- Pipe startup/handshake failure: fail launch (`LAUNCH_FAILED`), kill only the spawned child process, and release the profile lease. No silent TCP fallback.
- Child-process exit or pipe closure: reject pending CDP commands (`CDP_CLOSED`), transition session to `crashed`, stop handoff, and release lease.
- Profile lock: fail with `PROFILE_LOCKED`; never steal a live lock.
- Profile path violation: fail with `PROFILE_UNSAFE`.

### 4.5 Acceptance criteria

- Daily Chrome profile is never selected implicitly.
- CDP uses the launched process's private pipe transport; no TCP debugging listener is opened by the MVP launcher.
- A second launch against the same profile fails safely (`PROFILE_LOCKED`) without dropping the live session's lock.
- Shutdown terminates only the process spawned/owned by this manager.
- Crash/restart invalidates all page and element references.

### 4.6 Component Specification: Browser Controller

- **Status:** **Implemented in repository** (`neia/src/infra/launcher.ts`, `neia/src/infra/session.ts`); live Chrome behavior **Validation required**.
- **Purpose:** Spawn, attach to, supervise, and cleanly terminate a dedicated Stock Chrome process over a private pipe transport.
- **Responsibilities:** Executable discovery (`findChrome`), CLI flag sanitization (`FORBIDDEN` list), pipe spawn, `Browser.getVersion` readiness check, `LifecycleState` management, tab/window/navigation orchestration, and bounded graceful shutdown.
- **Internal workflow:** `BrowserSession.start()` acquires `ProfileLease` → `launch()` spawns Chrome with fds 3/4 pipes → binds `pipeTransport` to `CdpConnection` → validates `Browser.getVersion` → starts `TargetManager` & `DownloadGuard` → transitions to `running` → wires `ActionEngine` & `LocalHandoff` → watches `browser.exited`.
- **Inputs / Outputs:** Inputs: `SessionOptions` (`userId`, `profileId`, `headless`, `unsafeNoSandbox`, `extraArgs`, `executablePath`). Outputs: `BrowserProcess`, `BrowserSession` methods (`newTab`, `closeTab`, `activateTab`, `setWindowBounds`, `navigate`, `inspect`, `clearSite`), audit events.
- **Interfaces:** `LaunchOptions`, `BrowserProcess`, `SessionOptions`, `SessionPort` (`neia/src/actions/engine.ts`).
- **Dependencies:** `ProfileManager`, `CdpConnection`, `TargetManager`, `DownloadGuard`, `ContextEngine`, `ActionEngine`, `LocalHandoff`, `emitAudit`, Node `node:child_process`.
- **Failure handling:** Rejects forbidden flags (`LAUNCH_FAILED`); kills child & releases lease on handshake failure; transitions to `crashed` on unexpected exit; blocks non-`http(s)`/`about:blank` navigation (`NAVIGATION_FAILED`).
- **Security:** Blocks insecure Chrome flags; redacts URLs in timeout messages; closes unused stdio fds 0–2.
- **Performance:** Single process launch per session; 5 s graceful shutdown ceiling; 30 s default `Page.lifecycleEvent` (`load`) timeout.
- **Acceptance criteria:** Private pipe only; safe teardown of owned child only; crash invalidates session; forbidden flags fail pre-spawn.

### 4.7 Component Specification: Profile Manager

- **Status:** **Implemented in repository** (`neia/src/infra/profile.ts`); live Chrome lock tests **Validation required**.
- **Purpose:** Provision and lock isolated, NEIA-owned local browser profile directories.
- **Responsibilities:** Validate `userId`/`profileId`, reject personal Chrome/Chromium paths, enforce `0o700` permissions, maintain `.neia-profile.json`, manage PID lock `neia.lock`, clear only dead-PID locks, and support explicit `wipe()`.
- **Internal workflow:** `acquire()` computes `<root>/<userId>/<profileId>` → checks `assertNotPersonal` & `realpathSync` → creates `0o700` dir → checks non-symlink & POSIX mode (`0o077 === 0` on non-Windows) → writes/checks `.neia-profile.json` → clears `ESRCH` dead locks → writes `neia.lock` (`wx`, `0o600`) → returns `ProfileLease`.
- **Inputs / Outputs:** Inputs: `root`, `userId`, `profileId`. Outputs: `ProfileLease` (`dir`, `release()`).
- **Interfaces:** `ProfileManager`, `ProfileLease`.
- **Dependencies:** Node `node:fs`, `node:os`, `node:path`, `NeiaError`.
- **Failure handling:** Throws `PROFILE_UNSAFE` on bad IDs, personal profile overlap, symlinks, open permissions, or unmarked non-empty dirs; throws `PROFILE_LOCKED` on live/unreadable lock.
- **Security:** Never copies user cookies/sessions; fails closed on unreadable lock files; blocks symlinks.
- **Performance:** O(1) local filesystem metadata checks on start/stop/wipe.
- **Acceptance criteria:** Daily Chrome profiles rejected; concurrent launch fails with `PROFILE_LOCKED` without dropping live lock (`neia/tests/browser.test.ts`); `wipe()` requires stopped unmarked-free check.

## 5. CDP Controller Design

### 5.1 Responsibilities

The CDP controller (`neia/src/cdp/connection.ts`) owns transport framing, request IDs, session routing, timeouts, event dispatch, detach handling, and protocol error normalization. The Local Browser MVP uses a NUL-delimited JSON pipe transport (`pipeTransport`) over Chrome's dedicated file descriptors; a WebSocket adapter is not part of the launcher. No upper-level module constructs arbitrary CDP wire payloads from model content.

### 5.2 Domain initialization

Initialize only required domains per `page`/`iframe` target/session: `Page`, `Runtime`, `Network`, and recursive `Target.setAutoAttach` during target preparation (`neia/src/infra/targets.ts`), while `DOM`, `DOMSnapshot`, `Accessibility`, and `Input` operate across attached sessions as invoked by perception, context, visual, and action modules.

### 5.3 Reliability requirements

- Each command has a timeout (`15_000` ms default -> `CDP_TIMEOUT`).
- Transport/connection closure rejects all pending commands with `CDP_CLOSED`.
- Events are correlated strictly to their owning `sessionId`; missing session IDs are never guessed.
- `Runtime.releaseObjectGroup` is called on success and failure (`finally`) paths.
- Protocol differences and domain failures degrade explicitly (e.g., `Accessibility` unavailable, `DOM.getDocument` incremental fallback).

### 5.4 Security

CDP is a privileged browser-control interface. Keep the MVP's pipe file descriptors private to the spawned process; do not introduce a TCP/WebSocket debugging listener or forward arbitrary protocol methods through the bridge. Redact sensitive URL query values and process/profile details from logs.

### 5.5 Interface sketch

```ts
interface CdpPort {
  send<T>(method: string, params?: Record<string, unknown>, sessionId?: string,
          options?: { timeoutMs?: number; signal?: AbortSignal }): Promise<T>;
  on(method: string, listener: (event: unknown, sessionId?: string) => void): () => void;
  close(): Promise<void>;
}
```

This is a conceptual contract (**Specified**); `CdpConnection` (`neia/src/cdp/connection.ts`) is the **Implemented in repository** transport implementation (`send(method, params, sessionId)`, `on`, `close`).

### 5.6 Component Specification: CDP Session Manager

- **Status:** **Implemented in repository** (`neia/src/cdp/connection.ts`, used by `neia/src/infra/session.ts`).
- **Purpose:** Frame NUL-delimited JSON messages over Chrome's debugging pipe and route commands/events across CDP sessions.
- **Responsibilities:** Maintain monotonic request IDs and pending map, enforce 15 s timeouts, multiplex `sessionId`-scoped commands/events, safely ignore malformed JSON frames, and reject pending commands on close.
- **Internal workflow:** `pipeTransport()` splits `output` on byte `0x00` and writes `${message}\0` to `input` → `send()` creates pending entry + timer and serializes `{ id, method, params, sessionId }` → `receive()` resolves/rejects by `id` or notifies event listeners with `(params, sessionId)`.
- **Inputs / Outputs:** Inputs: `CdpTransport`, method/params/`sessionId`, event listeners. Outputs: `Promise<CdpPayload>`, unsubscribe callbacks.
- **Interfaces:** `CdpTransport`, `CdpConnection`, `pipeTransport()`, `CdpPayload`.
- **Dependencies:** Node `node:stream`, `NeiaError`.
- **Failure handling:** `CDP_CLOSED` on closed transport, `CDP_TIMEOUT` on expiry, `CDP_ERROR` on CDP error payload; malformed JSON ignored without crashing.
- **Security:** Pipe transport only (no TCP/WebSocket); never exposed directly over `neia.bridge/1`.
- **Performance:** Buffer slicing up to NUL byte; O(1) pending map lookup.
- **Acceptance criteria:** All pending promises reject on `close()`; commands correlate by `id`; events retain exact `sessionId`.

## 6. Early Shadow DOM Interception Architecture

### 6.1 Role

The hook is a supporting `ShadowRoot` reference collector and cross-check source, not the primary DOM/Shadow inspector and not a security boundary [**Implemented in repository**: `neia/src/shadow/bootstrap.ts`, `neia/src/shadow/registry.ts`]. CDP (`DOM.getDocument` / `DOM.describeNode` with `pierce: true`) can already serialize open, closed, and declarative closed roots in attached inspectable documents; the hook supplies live `ShadowRoot` object handles when CDP detects a root without serializing its children (`readCaptured()`), and detects `referenceMismatch` or `hookMiss` conditions (`neia/src/perception/inspect.ts`). Existing code in `neia/src/shadow/bootstrap.ts` explicitly states that the wrapper is detectable and replaceable in the main world.

### 6.2 Installation

- Register `BOOTSTRAP_SOURCE` using `Page.addScriptToEvaluateOnNewDocument` with `runImmediately: true` on every attached `page` and `iframe` target/session [**Implemented in repository**: `neia/src/infra/targets.ts`].
- Because `runImmediately: true` is set, Chrome also evaluates the script in already-loaded/existing documents rather than only future document creations [**Implemented in repository**].
- Keep the bootstrap small, synchronous, exception-safe, and free of network access or `window` globals (`Symbol.for("neia.hook")` on the wrapper function only; verified by `neia/tests/browser.test.ts` expectations) [**Implemented in repository**].
- Store host-to-root mappings in a closure-backed `WeakMap` (`registry`) accessed via `vault.get(host)`, read strictly through CDP `Runtime.getProperties` (`[[Scopes]]`) and `Runtime.callFunctionOn` [**Implemented in repository**: `neia/src/shadow/bootstrap.ts`, `neia/src/shadow/registry.ts`].
- Record only the fields implemented in `vault`: `get`, `late` (`document.readyState !== "loading" && !!(document.body && document.body.firstChild)`), `captured`, and `failures` [**Implemented in repository**]. Per-root metadata such as `version`, `sequence`, and `installTime` is **Specified** (proposed, not yet implemented).
- Install independently in each target/session (`page` and `iframe`); `TargetManager` uses `waitForDebuggerOnStart: true` to queue setup and preload registration before calling `Runtime.runIfWaitingForDebugger` in `Promise.allSettled`, ensuring attached targets are always resumed [**Implemented in repository**: `neia/src/infra/targets.ts`].

### 6.3 Capture limits

`attachShadow` interception sees only programmatic `Element.prototype.attachShadow` calls executed after the wrapper is installed in that realm [**Implemented in repository**]. When `runImmediately: true` runs in an already-loaded document (`late: true` / `predatesHook: true`), roots created prior to installation are **not** retroactively added to `vault` (`hookMiss: "hook_late"`). Likewise, declarative Shadow DOM (`<template shadowrootmode="...">`) is not observed by the `attachShadow` wrapper (`hookMiss: "declarative_or_prehook"`), and page scripts can replace the wrapper (`status: "tampered"`, `hookMiss: "hook_tampered"`). Even when the hook misses or is tampered with, CDP `DOM.getDocument({ pierce: true })` can still expose the serialized closed/declarative tree in attached inspectable documents [**Implemented in repository**; **Validation required**].

### 6.4 Integrity monitoring

Implemented `HookReport` (`neia/src/types.ts`, `neia/src/shadow/registry.ts`) tracks:
- `status`: `"installed" | "late" | "tampered" | "unavailable"`
- `captured`: count of intercepted `attachShadow` calls
- `failures`: count of `WeakMap.set` failures

`readHook()` checks whether `Element.prototype.attachShadow[Symbol.for("neia.hook")]` is intact; if absent or falsy it reports `"tampered"`, and if CDP property/scope inspection fails it reports `"unavailable"`. Extended fields (`version`, `installTime`, `lastObservedSequence`) and states (`degraded`, `failed`, `unsupported`, `unknown`) are **Specified** (proposed) and mapped in Section 8.1.

### 6.5 Acceptance criteria

- Hook registration (`runImmediately: true`) is attempted for every `page` and `iframe` target before marking `TargetRecord.ready` resolved [**Implemented in repository**].
- Hook `status` (`installed`, `late`, `tampered`, `unavailable`) is reported per frame in `FrameReport` and mapped into `FrameIdentity.injection` [**Implemented in repository**].
- Hook failure (`injection: "failed"` or `status: "tampered"` / `"unavailable"`) never blocks CDP-first inspection [**Implemented in repository**].
- `ShadowRecord.states` separately distinguishes `cdp_serialized` from `js_reference_captured`, `detected_not_inspectable`, and `hookMiss` reasons [**Implemented in repository**].
- Repository tests (`neia/tests/browser.test.ts` and fixtures under `neia/tests/fixtures/`) cover open, closed, nested, declarative, tampered, and OOPIF roots [**Implemented in repository**; live Chrome execution **Validation required**].

### 6.6 Component Specification: Injection Manager

- **Status:** **Implemented in repository** (`neia/src/shadow/bootstrap.ts`, `neia/src/shadow/registry.ts`, `neia/src/infra/targets.ts`); real-Chrome timing/tamper tests **Validation required**.
- **Purpose:** Install a stealthy, non-global main-world `Element.prototype.attachShadow` wrapper per frame and read its private closure vault strictly via CDP.
- **Responsibilities:** Provide `BOOTSTRAP_SOURCE`, register it via `Page.addScriptToEvaluateOnNewDocument` (`runImmediately: true`), preserve native `attachShadow` semantics (`name`, `length`, return value, exceptions), detect late installation (`vault.late`) and tampering (`Symbol.for("neia.hook")`), and expose `readHook()` / `capturedRoot()`.
- **Internal workflow:** `TargetManager.prepare()` registers `BOOTSTRAP_SOURCE` (`runImmediately: true`) → main-world IIFE wraps `Element.prototype.attachShadow` with `WeakMap` (`vault`) → `readHook()` verifies marker on `document.defaultView.Element.prototype.attachShadow`, traverses `[[Scopes]]` for `vault`, reads `late`/`captured`/`failures`, and `capturedRoot()` calls `vault.get(host)`.
- **Inputs / Outputs:** Inputs: `CdpConnection`, `sessionId`, `documentObjectId`, `hostObjectId`. Outputs: `HookHandle` (`report: HookReport`, `vaultId?`), `ShadowRoot` `objectId` or `undefined`.
- **Interfaces:** `BOOTSTRAP_SOURCE`, `HOOK_MARKER`, `HookHandle`, `readHook()`, `capturedRoot()`, `HookReport`, `HookStatus`.
- **Dependencies:** `CdpConnection`, `TargetManager`, `types.ts`.
- **Failure handling:** Native call executes first via `Reflect.apply`; missing marker -> `tampered`; scope read error -> `unavailable`; cross-realm host error -> `undefined`.
- **Security:** Adds zero `window` properties; never trusted as a security boundary; accessed read-only via CDP `[[Scopes]]`.
- **Performance:** Tiny synchronous IIFE per realm; `readHook()` uses 1 `callFunctionOn` + up to 3 `getProperties` calls per document.
- **Acceptance criteria:** `window` has zero `neia` globals; native `name`/`length`/`NotSupportedError` preserved (`neia/tests/browser.test.ts`); tamper/late reported without halting CDP.

## 7. CDP-First and Interception-Fallback Inspection Sequence

### 7.1 Required sequence

1. Resolve current page target and any child OOPIF sessions via `TargetManager.family(targetId)` [**Implemented in repository**: `neia/src/context/extract.ts`, `neia/src/infra/targets.ts`].
2. Wait for each target's `ready` setup promise (which seeds `FrameManager` with `Page.getFrameTree`).
3. Read primary DOM and shadow structure via `DOM.getDocument({ depth: -1, pierce: true })`, falling back to `{ depth: 1, pierce: true }` + bounded `DOM.describeNode({ backendNodeId, depth: 50, pierce: true })` (up to 200 subtrees) for truncated branches [**Implemented in repository**: `neia/src/perception/inspect.ts`].
4. Obtain Accessibility data per frame via `Accessibility.getFullAXTree({ frameId })` and true frame origin via `Page.createIsolatedWorld` + `Runtime.evaluate("self.origin")` [**Implemented in repository**].
5. Read per-document hook status and private `vault` handle via `readHook()` (`neia/src/shadow/registry.ts`).
6. For each non-user-agent shadow root in `node.shadowRoots`, record `cdp_serialized` if `children !== undefined || childNodeCount === 0`, attempt `capturedRoot()` correlation + `DOM.describeNode` check (`referenceMismatch`), and fall back to `readCaptured()` only if `!serialized && rootId && !referenceMismatch` [**Implemented in repository**: `neia/src/perception/inspect.ts`].
7. Walk each document for interactive candidates and local structural context (`walkDocument` in `neia/src/context/relationships.ts`), then run `DOMSnapshot.captureSnapshot({ computedStyles: ["visibility", "opacity"] })` once per process session to determine `visible` (`visibility !== "hidden" && opacity !== "0"`) [**Implemented in repository**: `neia/src/context/extract.ts`].
8. Compute viewport-relative bounds via `ownerChain()` + `DOM.getContentQuads` in batches of 50, derive element names/confidence, assemble `ContextIR`, and release remote object groups (`Runtime.releaseObjectGroup`) in `finally` [**Implemented in repository**].
9. On action request, re-resolve or reconcile the target element against fresh frame/DOM/AX/layout state before dispatch [**Implemented in repository**: `neia/src/actions/engine.ts`, `neia/src/context/reconcile.ts`].

### 7.2 Why this order

`DOM.getDocument({ pierce: true })` (supplemented by `DOM.describeNode({ pierce: true })`) preserves live `backendNodeId` identity, parent/frame relationships, and serialized open/closed/declarative shadow subtrees directly in the DOM tree [**Implemented in repository**]. `Accessibility.getFullAXTree` supplies semantic roles/names/states keyed by `backendDOMNodeId`, while `DOMSnapshot.captureSnapshot` is kept minimal (`visibility`, `opacity` only) to compute visibility without paying full layout-rect/all-style serialization overhead [**Implemented in repository**]. The `attachShadow` hook's `vault` is consulted only for correlation and for non-serialized shadow roots. *(Broader single-call `DOMSnapshot` structural/layout capture remains **Specified** for future profiling-driven adoption.)*

### 7.3 Fallback states

- Full `DOM.getDocument({ depth: -1 })` fails: falls back to `depth: 1` + incremental `DOM.describeNode` (budget 200) and records `"Full DOM.getDocument failed; subtrees were fetched incrementally"` + `truncated` if budget exhausted [**Implemented in repository**].
- `DOMSnapshot.captureSnapshot` fails: `visibility()` returns `undefined`; `element.visible` stays `null` (handled conservatively as unknown visibility in identity confidence) [**Implemented in repository**: `neia/src/context/extract.ts`, `neia/src/actions/resolve.ts`].
- `Accessibility.getFullAXTree` fails or returns empty: `ax.status = "unavailable"`, `ax_unavailable` warning emitted, naming falls back to `associated_label` → `attribute` → `text` [**Implemented in repository**].
- Hook unavailable/tampered/late: continues with CDP-first inspection; `FrameReport.hook.status` and `ShadowRecord.hookMiss` record the exact condition [**Implemented in repository**].
- OOPIF session inspection fails: `frames.setInspection(targetId, "failed")`, emits `frame_not_inspectable` warning, sets `reconciliation: "partial"` [**Implemented in repository**].
- Hook reference disagrees with CDP root (`node.backendNodeId !== sr.backendNodeId`): sets `ShadowRecord.referenceMismatch = true`, does not use `readCaptured()`, emits `shadow_reference_mismatch` warning [**Implemented in repository**].

## 8. Hook Integrity Monitoring and Missed-Root Detection

### 8.1 Coverage model and status mapping

The repository implements two distinct per-frame/per-document state enums plus a per-root `ShadowRecord` [**Implemented in repository**: `neia/src/types.ts`, `neia/src/frames/manager.ts`, `neia/src/shadow/bootstrap.ts`]. Proposed extended statuses (`degraded`, `failed`, `unsupported`, `unknown`, `version`, `sequence`, `installTime`) are **Specified** for future schema consolidation and must not be confused with current runtime fields:

| Concept | Implemented in repository (`neia/src/`) | Proposed in V1 Spec (**Specified**) | Mapping / Semantics |
|---|---|---|---|
| Hook integrity status (`HookReport.status`) | `"installed"` | `"installed"` (`integrity: "intact"`) | Wrapper symbol `Symbol.for("neia.hook")` intact; document did not look pre-loaded |
| Hook installed on loaded page (`HookReport.status`) | `"late"` | `"late"` | `runImmediately: true` evaluated after `readyState !== "loading" && body.firstChild` |
| Hook overwritten (`HookReport.status`) | `"tampered"` | `"degraded"` (when wrapper replaced) | `Element.prototype.attachShadow[Symbol.for("neia.hook")]` missing |
| Hook unreadable (`HookReport.status`) | `"unavailable"` | `"unknown"` / `"unsupported"` | `readHook()` failed or target/context unavailable |
| Frame injection lifecycle (`FrameIdentity.injection`) | `"pre_script_verified"`, `"registered_unverified"`, `"after_load"`, `"tampered"`, `"failed"` | Per-frame hook coverage state | Combines `waitingForDebugger`, registration success, `predatesHook`, and `HookReport.status` |
| Frame capability (`FrameIdentity.capability`) | `"full"`, `"cdp_only"`, `"unavailable"` | Inspection capability tier | `"full"` only when `injection === "pre_script_verified"` and `hook === "installed"` |
| Hook vault record (`bootstrap.ts`) | WeakMap `host -> root`, `late`, `captured`, `failures` | `frameId`, `hostId`, `sequence`, `mode`, `version`, `installTime` | Currently `frameId` & `mode` live on `FrameReport` / `ShadowRecord`, not inside `vault` |

Root counts are tracked separately by source (`HookReport.captured`, `HookReport.failures`, and `ShadowRecord.states` entries `cdp_serialized`, `js_reference_captured`, `detected_not_inspectable`, `alternative_detected`, `not_detected`, `uncertain`) and are never interchangeable [**Implemented in repository**].

### 8.2 Missed-root signals

Potential signals include:
- hook marker missing (`status: "tampered"`) or `readHook()` failed (`status: "unavailable"`);
- CDP identifies a shadow host/root not in the hook registry (`hookMiss`: `"declarative_or_prehook"`, `"hook_late"`, `"hook_tampered"`, `"hook_unavailable"`);
- CDP detects a root whose children could not be serialized and no valid hook fallback exists (`detected_not_inspectable`);
- CDP root `backendNodeId` disagrees with captured hook root (`referenceMismatch: true`);
- target attached after its document had already executed scripts (`predatesHook: true` / `injection: "after_load"`);
- declarative shadow-root evidence is present.

A signal indicates a specific coverage gap, not proof that an uninspectable closed root exists.

### 8.3 Monitoring policy

Run `readHook()` once per inspected document during `inspectSession()`, and report status through `FrameManager.verifyHook()`. Avoid polling every animation frame; record metadata only without logging full page content.

## 9. Automatic Target Attachment and OOPIF Lifecycle

### 9.1 Target model

A target is a Chrome debugging target (`page`, `iframe` OOPIF, worker, etc.). A frame is a document browsing context. A frame may move between owning sessions/processes during navigation or process swaps. Therefore `targetId`, `sessionId`, `frameId`, `loaderId`, and `parentFrameId` are distinct identifiers.

### 9.2 Attachment

At browser scope (`neia/src/infra/targets.ts`):
- enable flattened auto-attach (`autoAttach: true, waitForDebuggerOnStart: true, flatten: true`);
- listen for `Target.attachedToTarget` and `Target.detachedFromTarget`;
- for every `page` and `iframe` target, queue `Page.enable`, `Page.addScriptToEvaluateOnNewDocument({ source: BOOTSTRAP_SOURCE, runImmediately: true })`, `Page.setLifecycleEventsEnabled`, `Network.enable`, nested `Target.setAutoAttach`, and `Runtime.enable`, then immediately issue `Runtime.runIfWaitingForDebugger` and await `Promise.allSettled(setup)` so targets are always resumed even on partial setup failure [**Implemented in repository**: `neia/src/infra/targets.ts`];
- seed `FrameManager` with `Page.getFrameTree` after resume so pre-existing frames are registered (`predatesHook: !waitingForDebugger`).

### 9.3 OOPIF constraints

OOPIFs may have separate targets/sessions and independent process lifecycles. A main-frame `Runtime.evaluate` is not a substitute for a child target's execution context. Cross-origin status is not itself permission to bypass browser isolation. If a target is not exposed or cannot be attached, report the coverage gap (`frame_not_inspectable`) and mark context `partial`.

### 9.4 Acceptance criteria

- OOPIF creation, navigation, process swap, detach, and reattach are tested.
- Frame ownership changes update session mapping without confusing frame identity.
- No command is sent with a stale `sessionId`.
- `Target.setAutoAttach` recursion is verified against the supported Chrome versions.
- `waitForDebuggerOnStart` behavior is tested: newly attached targets are resumed promptly after setup, including setup-failure paths.

### 9.5 Component Specification: Target Manager

- **Status:** **Implemented in repository** (`neia/src/infra/targets.ts`).
- **Purpose:** Manage browser targets (`page`, `iframe` OOPIFs, workers), recursive auto-attach, per-target setup/preload injection, and bounded network metadata capture.
- **Responsibilities:** Subscribe to `Target.attachedToTarget` / `Target.detachedFromTarget`, enable flattened auto-attach with `waitForDebuggerOnStart: true`, prepare each `page`/`iframe` session, track target families (`page` + nested OOPIFs), and collect redacted network metadata.
- **Internal workflow:** `start()` attaches `Target.*` and network listeners → sends `Target.setAutoAttach` → awaits initial `ready` promises → on attach, creates `TargetRecord`, notifies `FrameManager.sessionAttached`, queues domain enables + `addScriptToEvaluateOnNewDocument(runImmediately: true)` + `Runtime.runIfWaitingForDebugger` → seeds `FrameManager` with `Page.getFrameTree`.
- **Inputs / Outputs:** Inputs: `CdpConnection`, optional `onAttach` audit callback. Outputs: `pages()`, `page(targetId)`, `family(targetId)`, `waitForPage()`, `network` ring buffer (max 500), `networkMark`, `frames` (`FrameManager`).
- **Interfaces:** `TargetManager`, `TargetRecord`.
- **Dependencies:** `CdpConnection`, `FrameManager`, `BOOTSTRAP_SOURCE`, `redactPath`, `NeiaError`.
- **Failure handling:** `Promise.allSettled` prevents setup failure from leaving target paused; marks `injection: "failed"` on preload failure without halting CDP inspection; throws `TARGET_NOT_FOUND` on missing tab.
- **Security:** Strips query/fragment/credentials via `redactPath` on network URLs; stores metadata only (no bodies, headers, cookies); audits `page`/`iframe` attach events.
- **Performance:** Parallel domain setup per target; bounded 500-entry ring buffer; 20 ms poll in `waitForPage()` up to 10 s.
- **Acceptance criteria:** Every `waitForDebuggerOnStart` target resumes; `family()` resolves multi-depth OOPIFs; detached sessions clean up `targets` and `frames`.

## 10. Frame-Aware Inspection Design

### 10.1 Frame identity contract

Implemented `FrameIdentity` (`neia/src/frames/manager.ts`) includes:
- `frameId`, `parentFrameId`, `targetId`, `sessionId` (stripped in `IRFrame`), `executionContextId` (stripped in `IRFrame`);
- redacted `url`, monotonic `generation`, `lifecycle` (`attached`, `loading`, `ready`, `swapping`), `isOopif`;
- `injection` (`pre_script_verified`, `registered_unverified`, `after_load`, `tampered`, `failed`), `capability` (`full`, `cdp_only`, `unavailable`), `inspection` (`not_inspected`, `ok`, `failed`).

### 10.2 Inspection rules

- Inspect each frame through the session that owns it (`inspectSession` + `FrameManager`).
- Do not assume the top-level page session owns every child frame.
- Measure `self.origin` from an isolated world (`Page.createIsolatedWorld` `neia-origin`) to handle `about:blank`, `srcdoc`, `data:`, and sandboxed opaque origins (`"null"`) accurately.
- Do not carry element references across `generation` (loader) changes.
- Rebuild parent/child relationships on frame attach, detach, DOM walk (`setParent`), navigation, and target swap (`reason: "swap"`).
- Keep per-frame failure and coverage state so one inaccessible frame does not erase the rest of the page's context.

### 10.3 Cross-origin

CDP can inspect an attached target through its protocol session; this is privileged local browser debugging, not a web-page same-origin script. Still, only inspect user-authorized tabs and frames, obey CIMS site/frame capabilities (`foreignOrigin`) and human approval policies, and do not use CDP to defeat authentication, CAPTCHA, anti-bot, or browser security boundaries.

### 10.4 Component Specification: Frame Manager

- **Status:** **Implemented in repository** (`neia/src/frames/manager.ts`).
- **Purpose:** Maintain authoritative `frameId`-keyed identity, session/OOPIF ownership, document `generation` counters, and hook/inspection capability state.
- **Responsibilities:** Track `Page.frameAttached`, `Page.frameNavigated`, `Page.navigatedWithinDocument`, `Page.frameStartedLoading`/`StoppedLoading`, `Page.frameDetached` (`swap` vs removal), and `Runtime.executionContext*`; track `sessionAttached`/`Detached`; keep strictly monotonic `generation` across removals/swaps; derive `InjectionStatus` and `InspectionCapability`.
- **Internal workflow:** Subscribes to CDP events in constructor before targets attach → `seed()` imports pre-existing `Page.getFrameTree` documents marking `predatesHook = !waitingForDebugger` → `navigated()` handles OOPIF ownership transfers (`own()`), increments `generation` on `loaderId` change, resets `predatesHook`/`hook`/`inspection` → `frameDetached(reason: "swap")` marks `swapping` instead of deleting.
- **Inputs / Outputs:** Inputs: CDP frame/execution-context events, `sessionAttached`/`Detached`, `registered()`, `seed()`, `setParent()`, `verifyHook()`, `setInspection()`. Outputs: `get(frameId)`, `list(sessionIds)` returning `FrameIdentity[]`.
- **Interfaces:** `FrameManager`, `FrameIdentity`, `SessionInfo`, `FrameLifecycle`, `InjectionStatus`, `InspectionCapability`, `InspectionStatus`.
- **Dependencies:** `CdpConnection`, `redactUrl`, `HookStatus`.
- **Failure handling:** Missing/detached sessions yield `undefined` or `capability: "unavailable"`; stale `generation` rejects element reuse; swap events do not prematurely drop frames; re-used `frameId` keeps strictly monotonic `generations`.
- **Security:** Redacts URLs via `redactUrl`; strips internal `sessionId` and `executionContextId` in `IRFrame`.
- **Performance:** O(1) `Map` lookups per event/query; recursive child removal on frame detach.
- **Acceptance criteria:** Process swaps preserve `frameId` and bump `generation` on `loaderId` change; stale parent events cannot hijack OOPIF ownership (`own()`); child frames clean up on parent detach.

## 11. Shadow DOM Inspection Engine

### 11.1 Evidence classes

- **Implemented in `ShadowRecord.states` (`neia/src/types.ts`):** `cdp_serialized` (CDP returned `children` or empty `childNodeCount === 0`), `js_reference_captured` (hook `vault` returned a `ShadowRoot` handle), `alternative_detected`, `detected_not_inspectable`, `not_detected`, `uncertain`.
- **Implemented in `IRElement.evidence` (`neia/src/context/ir.ts`):** `dom`, `ax`, `snapshot` (visibility), `hook` (present when element has `shadowHosts` and frame hook is `"installed"`).
- **Specified (proposed extensions):** `visual` crop corroboration and `inferred` slot/host heuristics.

### 11.2 Inspection workflow

1. `readDocument()` (`neia/src/perception/inspect.ts`) fetches the pierced DOM tree via `DOM.getDocument({ depth: -1, pierce: true })` (with `depth: 1` + bounded `DOM.describeNode({ pierce: true })` fallback).
2. `walk()` and `walkDocument()` (`neia/src/context/relationships.ts`) iterate `node.shadowRoots ?? []`, skipping `shadowRootType === "user-agent"`, and recurse into `sr.children` tracking `shadowDepth` / `shadowHosts` and `inClosedShadow` (`closed || sr.shadowRootType === "closed"`).
3. For each author shadow root, `shadow()` records `hostBackendNodeId`, `hostTag`, `frameId`, `mode: sr.shadowRootType`, `descendantCount`, and `cdp_serialized` when `sr.children !== undefined || sr.childNodeCount === 0`.
4. If `hook.vaultId` is available, `capturedRoot()` queries the `WeakMap` for the host; if found, adds `js_reference_captured` and verifies `DOM.describeNode({ objectId: rootId }).node.backendNodeId === sr.backendNodeId` (setting `referenceMismatch: true` if they differ).
5. If `!rootId`, sets `hookMiss` to `"declarative_or_prehook"` (when `hook.report.status === "installed"`) or `` `hook_${hook.report.status}` `` (`hook_late`, `hook_tampered`, `hook_unavailable`).
6. Only when `!serialized`: if `rootId && !record.referenceMismatch`, calls `readCaptured()` to extract visible text nodes via `Runtime.callFunctionOn`; otherwise adds `detected_not_inspectable` (and emits `shadow_not_inspectable` warning in `extract.ts`).

### 11.3 Nested roots and dynamic roots

Nested open and closed shadow roots are traversed recursively during `walk()`/`walkScope()` within the `MAX_ELEMENTS` (500) and `MAX_TEXT` (100,000 chars) budgets [**Implemented in repository**]. Dynamic roots created after hook installation are captured in `vault` and correlated if CDP does not serialize them. Dynamic mutation observation (`OBSERVE` in `neia/src/actions/probe.ts`) is used post-action for verification, not continuous inspection.

### 11.4 Declarative Shadow DOM

Declarative Shadow DOM (`<template shadowrootmode="open|closed">`) is parsed natively by Blink without calling `Element.prototype.attachShadow`, so the hook does **not** capture it (`hookMiss: "declarative_or_prehook"`). In attached, inspectable documents, `DOM.getDocument({ pierce: true })` can serialize declarative shadow roots (including `closed` mode) directly in `node.shadowRoots` [**Implemented in repository**; expected by `neia/tests/browser.test.ts`; live Chrome behaviour **Validation required**].

### 11.5 Closed roots — Protocol vs Test Expectations vs Validation Status

`Element.shadowRoot` returns `null` for closed roots in page JavaScript. Separating the three evidence tiers:
- **Protocol behaviour:** `DOM.getDocument({ pierce: true })` and `DOM.describeNode({ pierce: true })` operate across the CDP debugging boundary and can serialize closed-mode (including declarative closed-mode) shadow roots in attached, inspectable documents without relying on the `attachShadow` hook [**Implemented in repository**]. However, CDP does not guarantee serialization in every edge case (`detected_not_inspectable` handling remains mandatory), and unattached/inaccessible frames cannot be pierced.
- **What repository tests expect (`neia/tests/browser.test.ts`):** Expects `inspect()` to return buttons inside closed, nested closed, declarative closed (`Declared`), same-origin framed, cross-site OOPIF, and hook-tampered (`Still`) closed roots, while expecting `hookMiss: "declarative_or_prehook"` on the declarative root and `hookMiss: "hook_tampered"` on `/tamper`.
- **What still needs real-Chrome validation:** `neia/tests/browser.test.ts` and `neia/tests/*.browser.test.ts` were skipped because no Chrome binary was executed in the review environment; all closed-root and declarative assertions remain **Validation required** on supported Chrome releases.

### 11.6 Component Specification: Shadow DOM Inspector

- **Status:** **Implemented in repository** (`neia/src/perception/inspect.ts`); real-Chrome closed/declarative tests **Validation required**.
- **Purpose:** Perform CDP-first DOM and Shadow DOM tree discovery, correlate CDP shadow roots with hook references, and collect frame/element/text evidence.
- **Responsibilities:** Read pierced DOM tree (`DOM.getDocument` + incremental `DOM.describeNode`), skip `user-agent` shadow roots, correlate `node.shadowRoots` against `vault`, fall back to `readCaptured()` only for non-serialized roots with valid handles, gather AX tree and isolated-world origins, and enforce element/text caps.
- **Internal workflow:** `inspectSession()` runs `readDocument()` → `Page.getFrameTree` → recursively `walkDocument()` per frame → invokes `readHook()`, `accessibility()`, `frameOrigin()`, then `walk()` → calls `shadow(host, sr)` → emits `onDocument` → releases `"neia"` object group in `finally`.
- **Inputs / Outputs:** Inputs: `CdpConnection`, `sessionId`, `targetId`, `Inspection`, `InspectOptions`. Outputs: populated `Inspection` (`frames`, `elements`, `shadowRoots`, `segments`, `origins`, `limitations`, `truncated`, `title`).
- **Interfaces:** `inspectSession()`, `emptyInspection()`, `Inspection`, `InspectOptions`, `ShadowRecord`, `FrameReport`, `ElementRef`.
- **Dependencies:** `CdpConnection`, `shadow/registry.ts`, `context/provenance.ts`, `redactUrl`, `types.ts`.
- **Failure handling:** Depth `-1` failure degrades to `depth: 1` + 200-call `DOM.describeNode` budget; unreadable hook/AX/origin degrades per-frame; `referenceMismatch` blocks `readCaptured()` fallback; `releaseObjectGroup` always runs.
- **Security:** Reads `self.origin` in isolated world (`neia-origin`); redacts URLs; skips `script`/`style`/`noscript`/`textarea` text; never uses `value` as element name.
- **Performance:** Caps `MAX_ELEMENTS = 500`, `MAX_TEXT = 100_000`, `describeNode` budget `200`, `readCaptured()` elements `200`.
- **Acceptance criteria:** Exposes open, closed, nested, and declarative roots serialized by CDP; accurately classifies `cdp_serialized`, `js_reference_captured`, `detected_not_inspectable`, `hookMiss`, and `referenceMismatch`.

## 12. Accessibility Tree and DOMSnapshot Integration

### 12.1 DOMSnapshot and DOM Structure Roles

In the current codebase, **structural DOM discovery does not use `DOMSnapshot`**. Structure comes from `DOM.getDocument({ depth: -1, pierce: true })` + `DOM.describeNode` (`neia/src/perception/inspect.ts`) and `walkDocument()` (`neia/src/context/relationships.ts`) [**Implemented in repository**].

`DOMSnapshot.captureSnapshot` is called in `visibility()` (`neia/src/context/extract.ts`) strictly with `{ computedStyles: ["visibility", "opacity"] }` to compute `element.visible` (`visibility !== "hidden" && opacity !== "0"`) [**Implemented in repository**]. Extending `DOMSnapshot.captureSnapshot` to serve as a primary structural capture, compute layout rects (`includeDOMRects`), or inspect additional styles (`display`, `pointer-events`) is **Specified** (proposed, pending measured profiling).

### 12.2 Accessibility

Use Accessibility nodes (`Accessibility.getFullAXTree` / `getPartialAXTree`) to derive role, accessible name, description, safe range values, and `disabled`/`checked`/`selected`/`expanded`/`focused`/`required`/`readonly` states, mapped to DOM `backendNodeId` (`backendDOMNodeId`) [**Implemented in repository**: `neia/src/context/accessibility.ts`]. Preserve naming source as `ax`, `associated_label`, `attribute`, `text`, or `none`.

### 12.3 Data precedence

Implemented element naming precedence in `toElement()` (`neia/src/context/extract.ts`) [**Implemented in repository**]:
1. **AX accessible name** (`ax?.name`, `nameSource: "ax"` — Chromium's AX tree already resolves `aria-labelledby`/`aria-label` when AX is available);
2. **Associated label** (`context.label` from `<label for="...">` or wrapping `<label>`, `nameSource: "associated_label"`);
3. **Element attribute** (`attrs["aria-label"] || attrs.title || attrs.alt || attrs.placeholder` in that exact priority order, `nameSource: "attribute"`);
4. **Visible descendant text** (`candidate.text`, `nameSource: "text"`; suppressed for `textarea`, `select`, and `contenteditable`);
5. Fallback `nameSource: "none"`, `name: ""` (truncated to 200 chars).

**`value` is never used as an element name** (`neia/src/context/extract.ts`, `neia/src/perception/inspect.ts`), because it may contain passwords, secrets, or user-entered PII. Only safe range-widget values (`slider`, `progressbar`, `meter`, `scrollbar`) are copied into `element.value` (`neia/src/context/accessibility.ts`).

### 12.4 Limitations

AX trees can omit non-semantic content, flatten implementation details, or differ by Chrome version. `DOMSnapshot` can be large if expanded and becomes stale immediately after capture. A semantic role/name is not a guarantee that the corresponding element is actionable; every action still requires fresh target resolution and verification.

### 12.5 Component Specification: Accessibility Engine

- **Status:** **Implemented in repository** (`neia/src/context/accessibility.ts`, invoked by `neia/src/perception/inspect.ts` & `neia/src/context/reconcile.ts`).
- **Purpose:** Normalize CDP Accessibility nodes into a `backendDOMNodeId`-indexed semantic map without leaking typed input values.
- **Responsibilities:** Filter ignored/unmapped AX nodes, extract `role`, `name`, `description`, `states`, and allowlist `value` strictly for non-sensitive range roles.
- **Internal workflow:** `axByBackendId(nodes)` skips `node.ignored` or missing `backendDOMNodeId` → calls `axInfo(node)` → trims/truncates `name` & `description` (200 chars) → maps boolean/tristate states → sets `value` (50 chars) only if `role` is in `SAFE_VALUE_ROLES` (`slider`, `progressbar`, `meter`, `scrollbar`), else `null` while setting `hasValue`.
- **Inputs / Outputs:** Inputs: raw `CdpPayload[]`. Outputs: `AxInfo` or `Map<number, AxInfo>`.
- **Interfaces:** `AxInfo`, `axInfo()`, `axByBackendId()`, `AxStates`.
- **Dependencies:** `CdpPayload`, `ir.ts` (`AxStates`).
- **Failure handling:** Caller (`inspect.ts`) catches unavailable `Accessibility.getFullAXTree` and degrades to `status: "unavailable"`; missing properties default cleanly.
- **Security:** Redacts `value` (`null`) for textboxes, passwords, and all non-range controls.
- **Performance:** Single linear O(N) pass over AX nodes with bounded string slicing.
- **Acceptance criteria:** Only safe range values exposed; ignored AX nodes excluded; `backendDOMNodeId` aligns with `IRElement.backendNodeId`.

## 13. Lightweight Context Extraction

### 13.1 Goals

Create the smallest useful representation for a specific task while preserving enough identity and provenance to act safely. Do not send the entire page to the model.

### 13.2 Extraction policy

- Prefer interactive elements, headings, labels, dialogs, navigation, cards, table cell headers, and nearby relationships (`walkDocument`).
- Exclude scripts, styles, hidden nodes (`selectContext` filters `visible === false`), and raw text-input values by default.
- Cap text length (`MAX_TEXT = 100_000` in inspect; `name` ≤ 200 chars), element count (`MAX_ELEMENTS = 500`), and task selection (`limit = 10`).
- Redact URL query secrets (`redactUrl`) and exclude form input values before crossing the bridge.
- Keep source metadata, timestamp, frame, node identity, visibility, and confidence.
- Provide query-based selection (`selectContext`); if top candidates tie, report `ambiguous: true` instead of guessing.

### 13.3 Context IR

Current repository code defines `neia.context-ir/1.1` and `neia.context-delta/1.1` in `neia/src/context/ir.ts`, validated on the Python side in `backend/app/neia/context_ir.py`, and `ContextEngine` serializes a compact wire view (`NeiaSnapshotWire`). V1 preserves `neia.context-ir/1.x` compatibility and evolves through explicit schema versioning.

### 13.4 Token budget

Initial proposed guardrails (**Specified**, **Validation required** — not measured results):
- default task context: 40–100 interactive elements (`selectContext` currently caps query view at `limit = 10`);
- per-element visible text: 160–200 characters (`IRElement.name` capped at 200, `textOf` at 80);
- total text payload: 8–16 KiB before JSON overhead;
- relationships: bounded local `ElementContext` fields (`label`, `form`, `dialog`, `navigation`, `heading`, `card`, `cell`);
- no raw HTML by default;
- screenshot only on demand for ambiguous/occluded targets.

### 13.5 Component Specification: DOM Extractor

- **Status:** **Implemented in repository** (`neia/src/context/extract.ts`, `neia/src/context/relationships.ts`).
- **Purpose:** Transform per-session CDP documents into structured interactive `Candidate` and `IRElement` records with local semantic context, visibility, viewport bounds, and provenance.
- **Responsibilities:** Walk each document tree scope (isolating `id`/`label[for]` maps per shadow root/document), extract interactive elements and local context, check visibility via `DOMSnapshot`, compute top-level viewport bounds (`DOM.getContentQuads` + `ownerChain`), export AISL text segments, and emit `IRWarning`s.
- **Internal workflow:** `extractContext()` iterates `[page, ...oopifs]` invoking `inspectSession(..., { onDocument })` + `walkDocument()` → updates parent frames (`setParent`) → per process session, computes `ownerChain()`, runs `visibility()` (`DOMSnapshot` `["visibility", "opacity"]`), builds `IRElement` via `toElement()`, batches `DOM.getContentQuads` (50/batch), computes `confidenceOf()`, builds `provenanceBlock()`, and returns `{ ir, segments, origins }`.
- **Inputs / Outputs:** Inputs: `CdpConnection`, `TargetManager`, `targetId`, `revision`. Outputs: `{ ir: ContextIR, segments: TextSegment[], origins: Map<string, string> }`.
- **Interfaces:** `extractContext()`, `toElement()`, `labelMismatch()`, `walkDocument()`, `textOf()`, `Candidate`, `DocumentWalk`.
- **Dependencies:** `inspectSession`, `axByBackendId`, `ownerChain`, `quadBounds`, `provenanceBlock`, `confidenceOf`, `TargetManager`, `redactUrl`.
- **Failure handling:** Page-target failure throws `CDP_ERROR`; OOPIF failure marks frame `"failed"`, sets `reconciliation: "partial"`, warns `frame_not_inspectable`; missing `ownerChain` omits bounds and warns `frame_transform_unavailable`; missing `DOMSnapshot` leaves `visible: null`.
- **Security:** Never uses `value` for naming; suppresses text extraction on `textarea`, `select`, `contenteditable`, `script`, `style`, `noscript`; exports AX names/descriptions to AISL; redacts page URL.
- **Performance:** Batches `DOM.getContentQuads` in groups of 50; caps at `MAX_ELEMENTS = 500`; requests only 2 computed styles in `DOMSnapshot`.
- **Acceptance criteria:** Strict shadow-scope ID isolation (`walkScope`); exact `toElement()` naming precedence; bounds in top-level viewport CSS px.

### 13.6 Component Specification: Context Engine

- **Status:** **Implemented in repository** (`neia/src/context/engine.ts`, `ir.ts`, `select.ts`, `diff.ts`).
- **Purpose:** Act as the stateful per-tab facade owning revision sequencing, compact task-scoped selection, incremental deltas, reconciliation entrypoints, and wire serialization.
- **Responsibilities:** Serialize `capture(targetId)` calls per tab, store latest full `ContextIR` locally, compute `ContextDelta` (`diffContext`), filter task views (`selectContext`) with tie-based ambiguity detection, produce untrusted `NeiaSnapshotWire` (`wireText`), expose `reconcile()` and `screenshot()`, and purge state on `forget()`.
- **Internal workflow:** `capture()` serializes per `targetId` → increments `revision` → calls `extractContext()` → caches full `ir` → if `options.query` is given, filters `selectContext(ir, query)` (weighted token match, dropping hidden elements and scores `< max/2`, max 10) and sets `ambiguous` on top-2 score tie → builds `NeiaSnapshotWire` containing only selected elements' text when queried.
- **Inputs / Outputs:** Inputs: `targetId`, `{ query? }`, `elementId`, `{ scroll? }`. Outputs: `ContextResult` (`ir`, `delta`, `wire`, `ambiguous`), `Reconciliation`, `VisualResult`.
- **Interfaces:** `ContextEngine`, `ContextResult`, `elementSegments()`, `selectContext()`, `diffContext()`, `applyDelta()`, `renderDebug()`.
- **Dependencies:** `extractContext`, `selectContext`, `diffContext`, `reconcileElement`, `captureElement`, `wireText`, `TargetManager`, `NeiaError`.
- **Failure handling:** Unknown `elementId` throws `TARGET_NOT_FOUND`; per-tab promise chain recovers on error (`then(run, run)`); `applyDelta()` throws on `documentId` or `baseRevision` mismatch.
- **Security:** Full `ContextIR` stays in TypeScript; `wire` marks all content untrusted with per-frame origin provenance for AISL; query mode omits unrelated page text.
- **Performance:** Per-tab serialization avoids races; `diffContext` emits `null` for unchanged `shadowRoots`/`warnings`; query view capped at 10.
- **Acceptance criteria:** Monotonic revisions per tab; tie-based `ambiguous: true`; `applyDelta()` reproduces exact `ContextIR` or rejects gaps.

## 14. Context Reconciliation

### 14.1 Purpose

Reconcile multiple evidence sources for the same element (`DOM.getDocument`, `DOMSnapshot` visibility, AX, hook registry, frame metadata, geometry, and prior `ContextIR`). Reconciliation is on-demand per target reference (`reconcileElement`), not a page-wide continuously maintained graph.

### 14.2 Matching keys

Use strongest available identity in order:
1. `frameId` + `generation` + `backendNodeId` (`IRElement.id`);
2. `frameId` + CDP node correlation within same document generation;
3. hook `WeakMap` record correlated to host `backendNodeId` (`DOM.describeNode` check);
4. semantic/context description (`describeElement` query re-resolution) only when refreshing stale references via fresh capture and unique `resolveQuery`.

### 14.3 Reconciliation outcomes

Implemented `ReferenceStatus` (`neia/src/context/reconcile.ts`): `current`, `changed`, `stale_document`, `missing` (with `changes`: `role`, `name`, `states`, `visibility`, `layout`). Proposed V1 envelope states (`matched`, `updated`, `stale`, `ambiguous`, `conflict`, `unavailable`) are **Specified** in Section 20.10. If `generation` changed, prior identity is immediately `stale_document`; if `role` or `name` changed, `needsClarification = true` and `safeToRetry = false`.

### 14.4 Incremental updates

`diffContext` (`neia/src/context/diff.ts`) produces `neia.context-delta/1.1` ordered by `baseRevision` → `revision`; `applyDelta` (`diff.ts`, `backend/app/neia/context_ir.py`) rejects any delta whose `baseRevision` does not match the held revision.

### 14.5 Component Specification: Reconciliation Engine

- **Status:** **Implemented in repository** (`neia/src/context/reconcile.ts`, `neia/src/context/relationships.ts`).
- **Purpose:** Verify and refresh a previously captured `IRElement` on demand without re-extracting the entire page, classifying identity/state/layout drift.
- **Responsibilities:** Validate frame existence and `generation` match, check `isConnected` and `checkVisibility()`, refresh AX role/name/states via `Accessibility.getPartialAXTree`, refresh top-level viewport bounds via `DOM.getContentQuads`, recompute `confidenceOf()`, and set `safeToRetry` / `needsClarification`.
- **Internal workflow:** `reconcileElement()` checks `frames.get(previous.frameId)?.generation === previous.generation` (else `stale_document`) → `DOM.resolveNode` + `Runtime.callFunctionOn` (`isConnected`, `checkVisibility`) → `Accessibility.getPartialAXTree({ backendNodeId })` → `ownerChain` + `DOM.getContentQuads` → diffs `role`, `name`, `states`, `visibility`, `layout` → releases `"neia-reconcile"` group in `finally`.
- **Inputs / Outputs:** Inputs: `CdpConnection`, `FrameManager`, `family`, previous `IRElement`. Outputs: `Reconciliation` (`status`, `changes`, `element`, `safeToRetry`, `needsClarification`).
- **Interfaces:** `reconcileElement()`, `Reconciliation`, `ReferenceStatus`.
- **Dependencies:** `CdpConnection`, `FrameManager`, `axInfo`, `ownerChain`, `quadBounds`, `confidenceOf`.
- **Failure handling:** Stale frame/generation returns `stale_document`; detached node returns `missing`; failed `getContentQuads` sets `bounds: null`; `safeToRetry` is `true` only when changes are purely `"layout"` and `visible !== false`; role/name drift sets `needsClarification: true`.
- **Security:** Read-only connectedness/visibility probe without reading `.value`; preserves non-AX DOM name if AX name missing.
- **Performance:** Inspects a single `backendNodeId` (`resolveNode` + `callFunctionOn` + `getPartialAXTree` + `getContentQuads`).
- **Acceptance criteria:** Generation mismatch immediately invalidates reference; role/name drift blocks blind reuse; `"neia-reconcile"` object group always released.

## 15. Element Identity and Disambiguation

### 15.1 Stable reference

An `IRElement` reference (`id: ${frameId}:${generation}:${backendNodeId}`) is scoped to:
- `targetId` / `frameId`;
- document `generation` (bumped on loader/frame change);
- `backendNodeId`;
- `evidence` provenance and semantic `ElementContext`.

A reference is not a durable selector and must not survive navigation, target detach, or frame replacement without revalidation.

### 15.2 Resolution

- `resolveQuery()` (`neia/src/actions/resolve.ts`) requires every constraint in `TargetQuery` to match against a fresh `ContextIR`.
- If multiple candidates match (and no `nth` is supplied), it narrows to `visible === true && !states.disabled`; if still >1, it throws `ambiguous_target` with up to 8 candidates (`toCandidate`).
- If no candidates match, it throws a context-aware failure (`oopif_unavailable`, `shadow_not_inspectable`, `injection_failed`, `incomplete_context`, or `element_not_found`).
- Explicit `elementId` references are reconciled via `reconcileElement()` and re-resolved via `describeElement()` only if missing/stale.

### 15.3 Confidence

`IRElement.confidence` (`confidenceOf` in `ir.ts`, `[0, 1]`) and `IdentityConfidence` (`identityConfidence` in `resolve.ts`: `"low" | "medium" | "high"`) measure evidence quality, not statistical probability. Any `"low"` condition (`visible === null`, truncated/partial query inspection, or `nameSource === "none"`) overrides `"medium"` and blocks consequential actions (`ActionEngine.approve`).

### 15.4 Component Specification: Element Identity Engine

- **Status:** **Implemented in repository** (`neia/src/actions/resolve.ts`, `neia/src/actions/probe.ts`).
- **Purpose:** Deterministically resolve action targets against fresh `ContextIR`, disambiguate candidates without guesswork, score ordinal identity confidence, and probe live DOM facts safely.
- **Responsibilities:** Match `TargetQuery` constraints (`role`, `tag`, `frameId`, `name` exact/contains, `context.*`), reject zero or ambiguous multi-matches, map miss causes to inspection gaps, compute ordinal `IdentityConfidence`, generate `describeElement()` queries, and probe live DOM facts (`FACTS`).
- **Internal workflow:** `resolveQuery()` validates non-empty query → filters `ir.elements` via `matches()` → filters to visible & enabled if >1 match (throwing `ambiguous_target` if still >1 without `nth`) → `identityConfidence()` assigns lowest applicable tier → `probe.ts` runs `FACTS` via `DOM.resolveNode` + `Runtime.callFunctionOn` in `"neia-action"` group.
- **Inputs / Outputs:** Inputs: `ContextIR`, `TargetQuery`, `IRElement`, `ResolvedBy`. Outputs: `IRElement`, `IdentityConfidence`, `Facts` (`connected`, `visible`, `disabled`, `readOnly`, `editable`, `type`, `autocomplete`, `inForm`, `submits`, `checkable`, `checked`).
- **Interfaces:** `resolveQuery()`, `matches()`, `describeElement()`, `sameIdentity()`, `identityConfidence()`, `toCandidate()`, `resolveObject()`, `call()`, `FACTS`, `FOCUS`, `HAS_TEXT`, `SELECT`.
- **Dependencies:** `ContextIR`, `IRElement`, `ActionFailure`, `CdpConnection`.
- **Failure handling:** Throws typed `ActionFailure` (`invalid_request`, `ambiguous_target`, `element_not_found`, `oopif_unavailable`, `shadow_not_inspectable`, `injection_failed`, `incomplete_context`, `cdp_failed`).
- **Security:** `probe.ts` inspects structural/meta facts (`type`, `autocomplete`, `inForm`, `submits`) and checks `HAS_TEXT` in-page so typed values never cross CDP.
- **Performance:** Pure in-memory resolution over ≤ 500 `IRElement`s; single `FACTS` probe per targeted action.
- **Acceptance criteria:** Ties never broken by heuristic scores or DOM order unless `nth` is given; partial inspections downgrade query confidence to `"low"`; `sameIdentity()` verifies identity after approval waits.

## 16. On-Demand Visual Grounding and Screenshot Policy

### 16.1 When to capture

Capture a cropped screenshot only when explicitly requested (`ContextEngine.screenshot()` / `captureElement()`) for visual ambiguity, overlap/occlusion, icon-only controls, or explicit visual verification. Never capture screenshots automatically for every page or action, and never send full-page screenshots by default.

### 16.2 Procedure

1. Check frame `generation` freshness and refuse `input[type="password"]` (`sensitive_element`).
2. Locate element via `locateElement()` (`DOM.describeNode`, optional `DOM.scrollIntoViewIfNeeded`, `ownerChain()`, `DOM.getContentQuads`, `Page.getLayoutMetrics`).
3. Run `DOM.getNodeForLocation` hit-test (`hits()`) in both the element's frame and every ancestor frame.
4. Capture PNG clipped to 8 px padded `cropBounds()` (`Page.captureScreenshot`).
5. Attach `BrowserProvenance` tainted with `UNSCANNED_VISUAL_TAINT` (`"visual-unscanned"`) and `trust: "untrusted"`.

### 16.3 Privacy

Screenshots can contain personal/confidential pixels and are NOT covered by text-only AISL prompt-injection scanning (`UNSCANNED_VISUAL_TAINT`). Password inputs are blocked (`sensitive_element`); `isFresh()` bounds validity to 2,000 ms by default; screenshots are excluded from routine logs and audit events.

### 16.4 Component Specification: Visual Grounding Engine

- **Status:** **Implemented in repository** (`neia/src/context/visual.ts`).
- **Purpose:** Provide on-demand element hit-testing (including across OOPIF parent frames) and element-clipped screenshots with sensitivity guards and visual taint provenance.
- **Responsibilities:** Verify frame generation freshness, block `input[type="password"]` (`sensitive_element`), optionally scroll into view, compute cross-frame coordinates, run multi-frame `DOM.getNodeForLocation` hit-tests, capture clipped PNGs, and tag `UNSCANNED_VISUAL_TAINT` provenance.
- **Internal workflow:** `captureElement()` verifies frame generation → `DOM.describeNode` checks `type === "password"` → `locateElement()` computes viewport bounds, center point, 8 px `cropBounds()`, and hierarchical `hits()` (`target` / `occluded` / `unknown`) → `Page.captureScreenshot` clips to `{ x + pageX, y + pageY, width, height, scale: 1 }` → returns `VisualEvidence`.
- **Inputs / Outputs:** Inputs: `CdpConnection`, `FrameManager`, `family`, `pageSessionId`, `IRElement`, `{ scroll?, origin? }`. Outputs: `LocateResult` or `VisualResult` (`captured`, `stale_document`, `not_rendered`, `not_in_viewport`, `sensitive_element`, `transform_unsupported`).
- **Interfaces:** `locateElement()`, `captureElement()`, `cropBounds()`, `isFresh()`, `VisualEvidence`, `VisualResult`, `LocateResult`, `HitTest`.
- **Dependencies:** `CdpConnection`, `FrameManager`, `attributes()`, `ownerChain()`, `quadBounds()`, `provenanceFor()`, `UNSCANNED_VISUAL_TAINT`.
- **Failure handling:** Stale generation → `stale_document`; unsupported CSS transforms → `transform_unsupported`; zero quads → `not_rendered`; offscreen → `not_in_viewport`; hit-test errors → `"unknown"` (treated as non-clickable by `ActionEngine`).
- **Security:** Never auto-captured; blocks password inputs; tags `UNSCANNED_VISUAL_TAINT` + `trust: "untrusted"`; `isFresh()` expires after 2,000 ms.
- **Performance:** Invoked only on explicit `screenshot()` or `click`; clips to element + 8 px instead of full page.
- **Acceptance criteria:** Occluded or parent-covered OOPIF targets never report `"target"`; password inputs return `sensitive_element`; coordinates account for scroll and OOPIF offsets.

## 17. Action Execution and Verification

### 17.1 State machine

```mermaid
stateDiagram-v2
  [*] --> Inspect
  Inspect --> Plan: current evidence
  Inspect --> Failed: unavailable / stale
  Plan --> Authorize: consequential
  Plan --> Act: low-risk and allowed
  Authorize --> Act: bound AASF receipt
  Authorize --> Handoff: denied / human step
  Act --> Verify: dispatched
  Act --> Uncertain: post-dispatch error / timeout
  Verify --> Verified: fresh postcondition met
  Verify --> Completed: effect observed without explicit criterion
  Verify --> Failed: pre-dispatch or unmet non-consequential
  Verify --> Uncertain: outcome cannot be established
  Failed --> Recover: pre-dispatch retry-safe
  Recover --> Inspect: re-inspect
  Recover --> Handoff: unsafe / exhausted
  Verified --> [*]
  Completed --> [*]
  Handoff --> [*]
  Uncertain --> [*]
```

### 17.2 Action pipeline

1. Validate request schema, duplicate `requestId`, and `ActionGate` state (`ActionEngine.execute`).
2. Check CIMS capability (`checkCapability`) for target/destination HTTP(S) origin.
3. Inspect for blocking challenges (`captcha`, `anti_bot`, `otp`) via `inspectFamily` / `detectChallenges` (fail closed on probe failure).
4. Resolve unique target (`inspect()` -> `resolveQuery()` or `reconcileElement()`) and probe `FACTS`.
5. Enforce visibility, enabled, sensitive-field (`isSensitiveField`), editable, and foreign-frame CIMS checks (`checkFrameCapability`).
6. Classify consequentiality (`isConsequential`); if true, require `identity.level === "high"`, obtain bound `AASFApprovalReceipt`, re-capture page, verify `sameIdentity` + expiry + `targetFingerprint`, and re-check CIMS + challenges.
7. For clicks, verify `locateElement().hitTest === "target"`; check `ActionGate` epoch (`commit()`), and dispatch typed `Input.*` / `SELECT` once.
8. Run VERIFY (`gather`, `poll` expectations, `HAS_TEXT`/`SELECT`/toggle checks, `conclude`, `checkBoundary`).
9. Redact failure/evidence strings and return `ActionResult`.

### 17.3 Consequential actions

Payments, purchases, submissions, sending messages, account/destructive actions, form submits, `Enter` inside forms, and accepting `confirm`/`prompt`/`beforeunload` dialogs require AASF authorization (`obtainAASFApproval`) bound by SHA-256 `targetFingerprint`, `requestId`, and `expiresAt`. Legacy `approvals` cannot authorize consequential actions unless test-only `allowLegacyApprovals === true`. Dispatched consequential failures never retry and mark `escalate: "human"`.

### 17.4 Verification

Verification requires fresh multi-signal evidence (`DialogMonitor`, `watchMutations`, `networkSince`, `newTabs`, `newDocument`, `urlChanged`, built-in checks `HAS_TEXT`/`SELECT`/checkbox toggle, and polled `Expectation`). Pre-existing `alreadyTrue` expectations cannot produce `"verified"`; JS dialogs or post-dispatch uncertainties produce `"uncertain"`.

### 17.5 Existing implementation alignment

`neia/src/actions/engine.ts`, `policy.ts`, `observe.ts`, `resolve.ts`, `probe.ts`, and `recovery.ts` implement this pipeline (`ActionEngine`, per-tab serialization, challenge/CIMS/AASF/download/handoff gates, and `uncertain` outcomes). Live Chrome `.browser.test.ts` execution remains **Validation required**.

### 17.6 Component Specification: Action Engine

- **Status:** **Implemented in repository** (`neia/src/actions/engine.ts`, `neia/src/actions/policy.ts`); browser suites (`actions.browser.test.ts`, `blocking.browser.test.ts`, `enforcement.browser.test.ts`) **Validation required**.
- **Purpose:** Execute deterministic, per-tab serialized browser actions along `INSPECT → PLAN → ACT → VERIFY → RECOVER` under CIMS, AASF, challenge, handoff-gate, and download guardrails.
- **Responsibilities:** Enforce idempotent request IDs, gate dispatch behind `ActionGate` epochs, check CIMS capabilities (tab, foreign frame, and post-action/redirect origins), detect challenges, enforce literal-host SSRF and sensitive-field rules, obtain and re-verify bound AASF receipts after target re-capture, dispatch typed operations (`commit()`), and classify all failures safely.
- **Internal workflow:** `execute()` serializes per `targetId` → `run()` loops up to `MAX_ATTEMPTS = 2` → checks duplicate ID and `ActionGate` → `checkCapability()` → `perform()` → `onElement()` checks challenges, resolves target, probes `FACTS`, checks foreign-frame CIMS, runs `approve()` (high-confidence check, AASF receipt, re-capture + `sameIdentity` + expiry + `targetFingerprint` check), re-checks CIMS & challenges, verifies `hitTest === "target"`, runs `commit()`, dispatches once, runs VERIFY (`gather`, `conclude`, `checkBoundary`), and redacts result.
- **Inputs / Outputs:** Inputs: `ActionRequest`, `SessionPort`, `CdpConnection`, `TargetManager`, `ContextEngine`, `ActionOptions`. Outputs: `ActionResult`.
- **Interfaces:** `ActionEngine`, `SessionPort`, `ActionOptions`, `BlockedRequest`, `isConsequential()`, `isSensitiveField()`, `navigationProblem()`.
- **Dependencies:** `ContextEngine`, `TargetManager`, `DialogMonitor`, `watchMutations`, `networkSince`, `locateElement`, `resolveQuery`, `probe.ts`, `recovery.ts`, `challenge.ts`, `downloads.ts`, `handoff.ts`, `security.ts`.
- **Failure handling:** Catches all errors via `classify()`; forces `state: "uncertain"` whenever `dispatched === true` and an error or blocked download occurs; navigates away (`about:blank`) or closes tabs on unauthorized cross-origin redirects (`navigation_blocked`); tracks unresolved consequential fingerprints.
- **Security:** Fail-closed when `capabilities` or `aasf` ports are missing; blocks literal private/non-HTTP(S) hosts (noting DNS rebinding is outside literal-host check); blocks typing into password/OTP/card fields (`sensitive_field`); redacts all page-derived outputs; emits fire-and-forget audit events.
- **Performance:** Per-tab serialization (`queue`), 300 ms pre-dispatch retry sleep, 100 ms verification poll, `Runtime.releaseObjectGroup` in `finally`.
- **Acceptance criteria:** Zero arbitrary JS execution; consequential actions never dispatch without bound unexpired AASF receipt (unless test-only flag); `ActionGate` change aborts dispatch; post-dispatch uncertainty never marked `verified` or retried.

### 17.7 Component Specification: Verification Engine

- **Status:** **Implemented in repository** (`neia/src/actions/observe.ts` plus `gather`, `conclude`, `holds`, `poll` in `neia/src/actions/engine.ts`).
- **Purpose:** Establish post-action browser state using fresh multi-signal evidence rather than CDP command completion alone.
- **Responsibilities:** Monitor JS dialogs (`DialogMonitor` racing dispatch), attach action-scoped mutation/dialog observers (`watchMutations`), summarize relevant network requests (`Document`, `XHR`, `Fetch`), detect new tabs and frame generation changes, poll caller `Expectation`s, verify built-in criteria (`HAS_TEXT`, `SELECT`, toggle change), and separate `verified`, `completed`, `failed`, and `uncertain`.
- **Internal workflow:** Pre-dispatch records `urlBefore`, open `pages`, `networkMark`, `alreadyTrue`, and starts `watchMutations()` → races dispatch against `DialogMonitor.race()` → sleeps 100 ms for click/press → polls `expect` → runs `gather()` → checks built-in criteria if same document → `conclude()` sets `"verified"` only when a fresh expectation or built-in criterion became true, or `"uncertain"` on dialogs/missing effects.
- **Inputs / Outputs:** Inputs: pre-action baseline, `Expectation`, `timeoutMs`. Outputs: `ActionEvidence` (`mutations`, `dialogsAdded`, `urlChanged`, `newDocument`, `newTabs`, `jsDialog`, `network`), final `ActionState`.
- **Interfaces:** `DialogMonitor`, `MutationWatch`, `watchMutations()`, `summarizeNetwork()`, `networkSince()`, `JsDialog`.
- **Dependencies:** `CdpConnection`, `TargetManager`, `ContextEngine`, `probe.ts` (`OBSERVE`, `HAS_TEXT`, `SELECT`).
- **Failure handling:** Open JS dialog short-circuits `gather()` and forces `uncertain` / `unexpected_dialog`; observer `stop()` returns `null` if navigation destroyed document; unmet consequential expectations never return `failed` after dispatch.
- **Security:** `JsDialog.message` truncated to 200 chars and redacted; `expect` text check returns boolean only without exfiltrating page text; network summary retains counts/status only.
- **Performance:** 100 ms polling cadence; targeted `MutationObserver` scoped to element's root + `ownerDocument` for one action.
- **Acceptance criteria:** Pre-existing `alreadyTrue` expectations cannot yield `"verified"`; dialogs interrupt cleanly; partial/truncated pages cannot satisfy `present: false`.

## 18. Failure Detection and Recovery

### 18.1 Failure classes

Implemented `FailureCode` values (`neia/src/actions/recovery.ts`): `element_not_found`, `ambiguous_target`, `stale_reference`, `low_confidence`, `timeout`, `navigation_failed`, `navigation_blocked`, `frame_detached`, `shadow_not_inspectable`, `not_interactable`, `occluded`, `click_failed`, `unexpected_dialog`, `network_failed`, `layout_changed`, `verification_failed`, `incomplete_context`, `dom_ax_mismatch`, `interception_failed`, `injection_failed`, `cdp_failed`, `oopif_unavailable`, `approval_required`, `approval_denied`, `sensitive_field`, `human_step_required`, `download_blocked`, `duplicate_request`, `invalid_request`.

### 18.2 Retry rules

- Retry only up to `MAX_ATTEMPTS = 2` (`ActionEngine`), and only if `mayRetry()` permits it (`STRATEGIES[code].retry === true`, and if `dispatched`, only `!consequential && IDEMPOTENT.has(kind)` where `IDEMPOTENT` = `fill`, `select`, `navigate`, `wait`, `switch_tab`).
- Never retry a dispatched consequential action or security block (`navigation_blocked`, `download_blocked`, `approval_denied`, `human_step_required`, `sensitive_field`, `injection_failed`).
- Do not weaken authorization, capability, challenge, or handoff checks during recovery.
- Escalate `uncertain` outcomes to `"human"`.

### 18.3 Recovery ladder

1. Release object groups (`Runtime.releaseObjectGroup`) in `finally`.
2. On retry-safe failure, sleep 300 ms, re-check `ActionGate` and CIMS capabilities.
3. Re-inspect (`capture()` / `reconcileElement()`) and re-verify unique target identity.
4. Re-apply pre-dispatch safety gates.
5. If retry is disallowed or attempts exhausted, stop with typed `escalate` (`clarify`, `approve`, `human`, `none`).

### 18.4 Component Specification: Recovery Engine

- **Status:** **Implemented in repository** (`neia/src/actions/recovery.ts`, invoked in `neia/src/actions/engine.ts`).
- **Purpose:** Deterministically classify browser/security failures, govern retry eligibility without weakening guardrails, and assign escalation targets and security classes.
- **Responsibilities:** Map thrown errors (`ActionFailure`, `NeiaError`, unknown) to `FailureCode`, enforce `STRATEGIES` across all 29 codes, forbid unsafe post-dispatch retries (`mayRetry`), and downgrade post-dispatch `securityClass` from `"retry"` to `"record"`.
- **Internal workflow:** `ActionEngine.run()` catches error → `classify(error)` normalizes code & truncates message (120 chars) → `mayRetry()` gates loop continuation → final result sets `retrySafe: !dispatched && STRATEGIES[code].retry`, `escalate` (`"human"` if `uncertain`), and `securityClassOf()`.
- **Inputs / Outputs:** Inputs: `error`, `FailureCode`, `ActionKind`, `dispatched`, `consequential`, optional `securityCode`. Outputs: `{ code, message }`, `retrySafe`, `escalate`, `SecurityClass` (`block` / `human` / `retry` / `record`).
- **Interfaces:** `STRATEGIES`, `SECURITY_CLASSES`, `mayRetry()`, `securityClassOf()`, `classify()`.
- **Dependencies:** `NeiaError`, `classifySecurityFailure()` (`neia/src/security.ts`), `actions/types.ts`.
- **Failure handling:** Unknown errors map to `cdp_failed` with generic `"Unexpected browser error"`; security gate codes take precedence in `securityClassOf()`.
- **Security:** Consequential actions and security blocks never retry; `dispatched === true` never yields `retrySafe === true` (verified by `backend/app/neia/actions.py`).
- **Performance:** Pure synchronous O(1) lookups; bounded at `MAX_ATTEMPTS = 2`.
- **Acceptance criteria:** Exhaustive TypeScript `Record<FailureCode, ...>` coverage; post-dispatch consequential failures always escalate to `"human"`.

## 19. Network Observation and Redaction

### 19.1 Purpose

Network observation provides metadata for navigation and action verification, not a general packet capture or content-exfiltration channel.

### 19.2 Default collection

Allowlist only (`observeNetwork` in `neia/src/infra/targets.ts`):
- monotonic `seq`, `sessionId`, and `requestId`;
- `kind` (`request`, `response`, `failed`), `method`, `resourceType`, `status`, `error`;
- `url` stripped via `redactPath` (query string, fragment, and credentials removed).

Do not collect request/response bodies, cookies, authorization headers, POST payloads, form values, or complete query strings.

### 19.3 Redaction

`redactPath` / `redactUrl` (`neia/src/errors.ts`), `redactSensitive` (`neia/src/security.ts`), and `redact_security_payload` (`backend/app/neia/security.py`) strip URL credentials/queries/fragments, Bearer/JWT tokens, cookies, card numbers (Luhn), OTPs, and password strings before logs or bridge outputs. Network data remains untrusted supporting evidence and never authorizes actions.

### 19.4 Component Specification: Network Observer

- **Status:** **Implemented in repository** (`observeNetwork()` in `neia/src/infra/targets.ts`, `summarizeNetwork()` / `networkSince()` in `neia/src/actions/observe.ts`, `NetworkObservation` in `neia/src/types.ts`).
- **Purpose:** Capture minimal, redacted HTTP/network lifecycle metadata per CDP session as supporting verification evidence.
- **Responsibilities:** Enable `Network` per `page`/`iframe` target, listen to `Network.requestWillBeSent`, `Network.responseReceived`, and `Network.loadingFailed`, strip sensitive URL parts (`redactPath`), maintain a bounded 500-entry ring buffer (`network`, `networkMark`), and aggregate per-action `NetworkSummary`.
- **Internal workflow:** `observeNetwork()` subscribes to `CdpConnection` → appends `NetworkObservation` with `seq = ++networkMark` (evicting oldest > 500) → `ActionEngine` snapshots `mark` pre-dispatch and calls `networkSince(targets, mark, family)` post-action to aggregate `Document`/`XHR`/`Fetch` entries into `{ requests, documentStatus, failed, errorResponses }`.
- **Inputs / Outputs:** Inputs: CDP `Network.*` events, `networkMark`, `sessionIds`. Outputs: `NetworkObservation[]`, `NetworkSummary`.
- **Interfaces:** `NetworkObservation`, `NetworkSummary`, `summarizeNetwork()`, `networkSince()`.
- **Dependencies:** `CdpConnection`, `redactPath`, `TargetManager`.
- **Failure handling:** Empty `url` on `loadingFailed`; capped buffer prevents memory bloat; `documentStatus` defaults to `null`.
- **Security:** Metadata only—no bodies, cookies, headers, POST payloads, or query strings; supporting evidence only.
- **Performance:** Fixed O(1) push/shift ring buffer of 500 entries; summary filters `seq > mark`.
- **Acceptance criteria:** Query strings/userinfo absent from `NetworkObservation.url`; ring buffer ≤ 500; `seq` monotonic across evictions (`neia/tests/browser.test.ts`).

## 20. JSON/IR Schemas and Communication Contracts

### Contract Inventory, Stable Identifiers & Backward Compatibility

- **Existing implemented contracts:**
  - `neia.context-ir/1.1` (`neia/src/context/ir.ts`, `backend/app/neia/context_ir.py`, `neia/contracts/context-ir.schema.json`)
  - `neia.context-delta/1.1` (`neia/src/context/ir.ts`, `neia/src/context/diff.ts`, `backend/app/neia/context_ir.py`, `neia/contracts/context-delta.schema.json`)
  - `neia.page-snapshot/1.1` + `NeiaSnapshotWire` (`neia/src/types.ts`, `neia/contracts/page-snapshot.schema.json`)
  - `neia.action-result/1.x` + `ActionRequest` (`neia/src/actions/engine.ts`, `neia/src/bridge/protocol.ts`, `backend/app/neia/actions.py`, `neia/contracts/action-result.schema.json`)
  - `neia.bridge/1` (`neia/src/bridge/protocol.ts`, `neia/src/bridge/serve.ts`, `backend/app/neia/bridge.py`)
  - `test-evidence` (`neia/contracts/test-evidence.schema.json`, validated in `backend/app/neia/evidence.py`)
- **Proposed V1 standalone contracts (`§20.1`–`§20.15`):** **Specified** (`1.0.0`) to consolidate/extend internal types without breaking `neia.context-ir/1.x` or `neia.bridge/1`.
- **Stable identifiers & reference invalidation:** `documentId`/`targetId` identifies a tab; `frameId` identifies a frame across swaps; monotonic `generation` increments on `loaderId` changes and removals; `IRElement.id` (`${frameId}:${generation}:${backendNodeId}`) invalidates automatically whenever `frameId` or `generation` changes (`context_ir.py` rejects mismatches); `requestId` enforces idempotency once `dispatched === true`.
- **Versioning & backward compatibility:** `backend/app/neia/context_ir.py` accepts `neia.context-ir/1.x` and `neia.context-delta/1.x`, tolerates unknown additive fields on minor versions (the JSON schema files do not; see §20.17), allows `1.0` without `provenance`, requires `provenance` from `1.1`, and rejects non-`1.x` major versions. `neia.bridge/1` preserves stdio NDJSON framing and size caps (`MAX_LINE = 1_000_000` TS, `MAX_BYTES = 4_000_000` IR, `200_000` action result).

### 20.1 Common envelope

**Status:** **Specified** (`neia.message` `1.0.0`); existing stdio wire uses `neia.bridge/1` `{ id, method, params | result | error }` (**Implemented in repository**: `neia/src/bridge/protocol.ts`).

```json
{
  "schema": "neia.message",
  "schemaVersion": "1.0.0",
  "messageId": "msg_<opaque>",
  "sessionId": "session_<opaque>",
  "createdAt": "2026-01-01T00:00:00.000Z",
  "payload": {}
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schema` | string | Required | No | Exact literal `"neia.message"` |
| `schemaVersion` | string | Required | No | SemVer `^\d+\.\d+\.\d+$` |
| `messageId` | string | Required | No | Non-empty opaque ID (`msg_*`) |
| `sessionId` | string | Required | No | Opaque session token; never raw CDP WebSocket URL |
| `createdAt` | string | Required | No | ISO-8601 UTC timestamp |
| `payload` | object | Required | No | Must match inner typed contract; size-bounded |

**Lifecycle:** Stable identifiers: message identifiers in the envelope. Invalidation: a new browser session invalidates all carried references. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.2 Page metadata

**Status:** **Specified** (`neia.page-metadata` `1.0.0`); existing fields live in `ContextIR.page` & `PageSnapshot` (**Implemented in repository**: `neia/src/context/ir.ts`, `neia/src/types.ts`).

```json
{
  "schema": "neia.page-metadata",
  "schemaVersion": "1.0.0",
  "targetId": "target-id",
  "url": "https://example.test/path",
  "origin": "https://example.test",
  "title": "Example",
  "loaderId": "loader-id",
  "capturedAt": "2026-01-01T00:00:00.000Z",
  "isSecureContext": true,
  "inspectionStatus": "complete"
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schema` / `schemaVersion` | string | Required | No | `"neia.page-metadata"` / SemVer |
| `targetId` | string | Required | No | Non-empty active tab target ID |
| `url` | string | Required | No | Redacted URL (`redactUrl`: no query/fragment/userinfo) |
| `origin` | string | Required | No | Normalized `http(s)` origin or `"null"` |
| `title` | string | Required | No | Untrusted string; truncated (≤ 300 chars in `ContextIR.page`) |
| `loaderId` | string | Required | No | Current document loader ID |
| `capturedAt` | string | Required | No | ISO-8601 timestamp |
| `isSecureContext` | boolean | Required | No | Boolean |
| `inspectionStatus` | string | Required | No | `"complete"`, `"partial"`, or `"failed"` |

**Lifecycle:** Stable identifiers: `documentId` / `targetId`. Invalidation: navigation or document replacement. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.3 Frame identity and hierarchy

**Status:** `IRFrame` **Implemented in repository** (`neia/src/frames/manager.ts`, `neia/src/context/ir.ts`); `neia.frame` envelope **Specified**.

```json
{
  "schema": "neia.frame",
  "schemaVersion": "1.0.0",
  "frameId": "frame-id",
  "parentFrameId": null,
  "targetId": "target-id",
  "url": "https://example.test/path",
  "generation": 2,
  "lifecycle": "ready",
  "isOopif": false,
  "injection": "pre_script_verified",
  "capability": "full",
  "inspection": "ok"
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `frameId` | string | Required | No | Non-empty unique frame ID |
| `parentFrameId` | string | Required | Yes | `null` for root; else known `frameId` (no cycles) |
| `targetId` | string | Required | No | Owning CDP target ID |
| `url` | string | Required | No | Redacted URL (`redactUrl`) |
| `generation` | integer | Required | No | `>= 0`; monotonic across navigations/removals |
| `lifecycle` | string | Required | No | `"attached"`, `"loading"`, `"ready"`, or `"swapping"` |
| `isOopif` | boolean | Required | No | `true` iff owning session `type === "iframe"` |
| `injection` | string | Required | No | `"pre_script_verified"`, `"registered_unverified"`, `"after_load"`, `"tampered"`, `"failed"` |
| `capability` | string | Required | No | `"full"`, `"cdp_only"`, `"unavailable"` |
| `inspection` | string | Required | No | `"not_inspected"`, `"ok"`, `"failed"` |
| `schema` / `schemaVersion` / `loaderId` / `origin` / `ownershipGeneration` | string / int | Optional (**Specified**) | No | Proposed V1 additions (`sessionId` & `executionContextId` never exported) |

**Lifecycle:** Stable identifiers: `frameId` plus `generation`. Invalidation: `loaderId` change, frame swap or detach. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.4 Shadow inspection status

**Status:** `HookReport` & `ShadowRecord` **Implemented in repository** (`neia/src/types.ts`); `neia.shadow-status` summary **Specified**.

```json
{
  "schema": "neia.shadow-status",
  "schemaVersion": "1.0.0",
  "frameId": "frame-id",
  "hook": {
    "status": "installed",
    "captured": 3,
    "failures": 0
  },
  "cdp": {
    "domGetDocument": "available",
    "domSnapshotVisibility": "available",
    "serializedRootCount": 4,
    "detectedNotInspectableCount": 0
  },
  "hookMisses": ["declarative_or_prehook"],
  "warnings": ["declarative_or_prehook"]
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `frameId` | string | Required | No | Must match a frame in `frames[]` |
| `hook.status` | string | Required | No | `"installed"`, `"late"`, `"tampered"`, `"unavailable"` (**Implemented**) |
| `hook.captured` / `hook.failures` | integer | Required | No | `>= 0` (**Implemented**) |
| `hostBackendNodeId` (`ShadowRecord`) | integer | Required | No | Positive backend node ID |
| `hostTag` (`ShadowRecord`) | string | Required | No | Lowercase element tag |
| `mode` (`ShadowRecord`) | string | Required | No | `"open"`, `"closed"`, or `"unknown"` |
| `states` (`ShadowRecord`) | string[] | Required | No | Subset of `js_reference_captured`, `cdp_serialized`, `alternative_detected`, `detected_not_inspectable`, `not_detected`, `uncertain` |
| `hookMiss` (`ShadowRecord`) | string | Optional | No | `"hook_late"`, `"hook_tampered"`, `"hook_unavailable"`, `"declarative_or_prehook"` |
| `referenceMismatch` (`ShadowRecord`) | boolean | Optional | No | `true` only if hook root != CDP root `backendNodeId` |
| `descendantCount` (`ShadowRecord`) | integer | Required | No | `>= 0` |
| `cdp.*` / `warnings` (`neia.shadow-status`) | object / string[] | Optional (**Specified**) | No | Proposed per-frame summary fields |

**Lifecycle:** Stable identifiers: `frameId`, `hostBackendNodeId`. Invalidation: new document generation or removal of the host. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.5 Element identity

**Status:** `IRElement` **Implemented in repository** (`neia/src/context/ir.ts`) & `ElementRef` (`neia/src/types.ts`); `neia.element-identity` envelope **Specified**.

```json
{
  "schema": "neia.element-identity",
  "schemaVersion": "1.0.0",
  "elementId": "el_<opaque>",
  "targetId": "target-id",
  "frameId": "frame-id",
  "loaderId": "loader-id",
  "revision": 12,
  "backendNodeId": 31,
  "role": "button",
  "name": "Continue",
  "nameSource": "accessibility",
  "visible": true,
  "enabled": true,
  "identityConfidence": 0.97,
  "freshness": "current"
}
```

| Field (`IRElement`) | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `id` | string | Required | No | Exact `${frameId}:${generation}:${backendNodeId}` (`context_ir.py` enforces) |
| `frameId` | string | Required | No | Must reference frame in `frames[]` |
| `generation` | integer | Required | No | Must equal referenced frame's `generation` |
| `backendNodeId` | integer | Required | No (Yes in **Specified** `20.5`) | Session/document-scoped node integer |
| `tag` / `role` / `name` | string | Required | No | `name` ≤ 200 chars; untrusted; `value` never used for `name` |
| `nameSource` | string | Required | No | `"ax"`, `"associated_label"`, `"attribute"`, `"text"`, `"none"` |
| `description` / `placeholder` / `value` | string | Required | Yes | `value` non-null only for safe range roles (`≤ 50` chars) |
| `hasValue` / `inClosedShadow` | boolean | Required | No | Boolean |
| `states` | `AxStates` | Required | No | Optional booleans + `checked` tristate |
| `context` | `ElementContext` | Required | No | Scoped local context fields |
| `shadowHosts` | integer[] | Required | No | Outermost-first host `backendNodeId`s |
| `bounds` | `Bounds` | Required | Yes | Viewport CSS px `{x, y, width, height}` or `null` |
| `visible` | boolean | Required | Yes | `null` if `DOMSnapshot` failed |
| `evidence` | string[] | Required | No | Subset of `["dom", "ax", "snapshot", "hook"]` |
| `confidence` | number | Required | No | Heuristic `[0, 1]` rounded to 2 decimals |

**Lifecycle:** Stable identifiers: element `id` (`frameId:generation:backendNodeId`). Invalidation: any change of `frameId`, `generation` or backend node. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.6 Accessibility metadata

**Status:** `AxInfo` **Implemented in repository** (`neia/src/context/accessibility.ts`); `neia.accessibility` envelope **Specified**.

```json
{
  "schema": "neia.accessibility",
  "schemaVersion": "1.0.0",
  "role": "textbox",
  "name": "Search",
  "description": null,
  "value": null,
  "states": {
    "disabled": false,
    "focused": false,
    "checked": null,
    "expanded": null,
    "selected": null
  },
  "source": "cdp_accessibility"
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `role` | string | Required | No | String from CDP AX node (`""` if absent) |
| `name` | string | Required | No | Trimmed, `≤ 200` chars |
| `description` | string | Required | No (Yes in **Specified**) | Trimmed, `≤ 200` chars |
| `value` | string | Required | Yes | `null` unless role in `SAFE_VALUE_ROLES` (`≤ 50` chars) |
| `hasValue` | boolean | Required (`AxInfo`) | No | Indicates non-empty raw AX value safely |
| `states` | object | Required | No | Booleans (`disabled`, `focused`, `expanded`, `selected`, `required`, `readonly`) + `checked` |
| `source` (`20.6`) | string | Optional (**Specified**) | No | `"cdp_accessibility"` |

**Lifecycle:** Stable identifiers: the owning element `id`. Invalidation: the element is invalidated or a newer AX capture replaces it. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.7 Context relationships

**Status:** `ElementContext` **Implemented in repository** (`neia/src/context/relationships.ts`, `ir.ts`); `neia.context-relationship` graph edge **Specified**.

```json
{
  "schema": "neia.context-relationship",
  "schemaVersion": "1.0.0",
  "fromElementId": "el_a",
  "toElementId": "el_b",
  "type": "label_for",
  "confidence": 0.92,
  "source": "dom_accessibility"
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `ElementContext.{label,form,dialog,navigation,heading}` | string | Optional | No | Scoped local context text (`≤ 80` chars) |
| `ElementContext.card` | `{ title?: string; price?: string }` | Optional | No | Price regex + heading/name |
| `ElementContext.cell` | `{ row?: string; column?: string }` | Optional | No | Row & column header text |
| `fromElementId` / `toElementId` / `type` / `confidence` / `source` (`20.7`) | string / number | Optional (**Specified**) | No | Proposed explicit graph-edge schema (`confidence` in `[0, 1]`) |

**Lifecycle:** Stable identifiers: source and target element IDs. Invalidation: either endpoint is invalidated. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.8 Bounding box

**Status:** `Bounds` **Implemented in repository** (`neia/src/context/ir.ts`, `geometry.ts`); `neia.bounding-box` wrapper **Specified**.

```json
{
  "schema": "neia.bounding-box",
  "schemaVersion": "1.0.0",
  "frameId": "frame-id",
  "elementId": "el_a",
  "x": 10,
  "y": 20,
  "width": 120,
  "height": 32,
  "coordinateSpace": "viewport_css_px",
  "capturedAt": "2026-01-01T00:00:00.000Z"
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `x`, `y` | number | Required | No | Finite top-level viewport CSS pixels (`Number.isFinite`) |
| `width`, `height` | number | Required | No | Finite, `>= 0` |
| `frameId` / `elementId` / `coordinateSpace` / `capturedAt` (`20.8`) | string | Optional (**Specified**) | No | Proposed standalone wrapper; `coordinateSpace: "viewport_css_px"` |

**Lifecycle:** Stable identifiers: the owning element `id`. Invalidation: scroll, resize, layout change or new generation. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.9 Evidence provenance

**Status:** `BrowserProvenance` & `ProvenanceWire` **Implemented in repository** (`neia/src/security.ts`, `types.ts`, `backend/app/neia/security.py`); `neia.evidence-provenance` envelope **Specified**.

```json
{
  "schema": "neia.evidence-provenance",
  "schemaVersion": "1.0.0",
  "evidenceId": "ev_<opaque>",
  "source": "cdp_snapshot",
  "targetId": "target-id",
  "frameId": "frame-id",
  "revision": 12,
  "capturedAt": "2026-01-01T00:00:00.000Z",
  "trust": "untrusted_page_data",
  "redaction": "applied"
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `sourceId` / `source_id` | string | Required | No | Non-empty, truncated to 128 chars in Python validator |
| `origin` | string | Required | No | Normalized `http(s)` origin, or `"null"` only when `"opaque-origin"` in `taint` |
| `frameId` / `frame_id` | string | Required | No | ≤ 256 chars |
| `capturedAt` / `captured_at` | string | Required | No | ISO-8601 timestamp (≤ 64 chars) |
| `contentKind` / `content_kind` | string | Required | No | `"visible_text"`, `"accessibility"`, `"dom_attribute"`, `"document"` |
| `trust` | string | Required | No | Must equal `"untrusted"` in `BrowserProvenance` (reject any other value) |
| `taint` | string[] | Required | No | Non-empty strings; always includes `"web-content"` |

**Lifecycle:** Stable identifiers: source, frame and capture time. Invalidation: never rewritten; a new capture creates a new record. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.10 Confidence and reconciliation

**Status:** `Reconciliation` **Implemented in repository** (`neia/src/context/reconcile.ts`); `neia.reconciliation` envelope **Specified**.

```json
{
  "schema": "neia.reconciliation",
  "schemaVersion": "1.0.0",
  "elementId": "el_a",
  "status": "matched",
  "confidence": {
    "identity": 0.98,
    "freshness": 1,
    "uniqueness": 1,
    "provenance": 1,
    "aggregate": 0.98
  },
  "sources": ["cdp_dom", "accessibility"],
  "conflicts": [],
  "baseRevision": 11,
  "revision": 12
}
```

| Field (`reconcile.ts`) | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `status` | string | Required | No | `"current"`, `"changed"`, `"stale_document"`, `"missing"` (proposed `20.10`: `"matched"`..`"unavailable"`) |
| `changes` | string[] | Required | No | Subset of `["role", "name", "states", "visibility", "layout"]` |
| `element` | `IRElement` | Required | Yes | `null` when `stale_document` or `missing` |
| `safeToRetry` | boolean | Required | No | `true` iff changes are purely `"layout"` and `visible !== false` |
| `needsClarification` | boolean | Required | No | `true` on identity drift (`role`/`name`) or invalid reference |
| `confidence.*` / `sources` / `conflicts` / `baseRevision` (`20.10`) | object / array / int | Optional (**Specified**) | No | Proposed unified report (`aggregate` in `[0, 1]`) |

**Lifecycle:** Stable identifiers: the reconciled element `id`. Invalidation: each new reconciliation supersedes it. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.11 Action state, Verification, and Recovery (`neia.action-result/1.x` + Proposed Envelopes)

**Status:** `ActionResult` **Implemented in repository** (`neia/src/actions/engine.ts`, `recovery.ts`, `backend/app/neia/actions.py`, `neia/contracts/action-result.schema.json`); standalone `neia.action-state`, `neia.verification`, `neia.recovery` **Specified**.

```json
{
  "schema": "neia.action-state",
  "schemaVersion": "1.0.0",
  "requestId": "req_<opaque>",
  "state": "dispatched",
  "dispatched": true,
  "consequential": false,
  "attempt": 1,
  "targetElementId": "el_a",
  "authorization": "not_required",
  "capability": "allowed",
  "updatedAt": "2026-01-01T00:00:00.000Z"
}
```

**`ActionResult` (Implemented in repository)**

| Field (`ActionResult`) | Type | Req/Opt | Nullable | Validation rule (`actions.py` / `engine.ts`) |
|---|---|---|---|---|
| `schemaVersion` | string | Required | No | Regex `neia\.action-result/1\.\d+` |
| `requestId` | string | Required | No | Must match caller's `request.id` |
| `kind` | string | Required | No | `click`, `fill`, `type`, `select`, `press`, `scroll`, `navigate`, `wait`, `dialog`, `new_tab`, `switch_tab`, `close_tab` |
| `state` | string | Required | No | `"dispatched"`, `"completed"`, `"verified"`, `"failed"`, `"uncertain"` |
| `dispatched` | boolean | Required | No | Must be `true` for `dispatched`/`completed`/`verified`/`uncertain` (except `wait` + `verified`) |
| `consequential` | boolean | Required | No | Raised if `facts`/name heuristic matches; never downgraded by model |
| `failure` | object | Required | Yes | `{ code, message, securityClass? }` or `null`; `message` redacted |
| `identity` | object | Required | Yes | `{ level, reasons }` or `null`; redacted |
| `elementId` / `newTargetId` | string | Required | Yes | Opaque ID or `null` |
| `candidates` | array | Required | No | Max 8 disambiguation items; redacted |
| `evidence` | object | Required | No | `mutations`, `dialogsAdded`, `urlChanged`, `newDocument`, `newTabs`, `jsDialog`, `network` |
| `retrySafe` | boolean | Required | No | **Must be `false` whenever `dispatched === true`** (`actions.py` enforces) |
| `escalate` | string | Required | No | `"none"`, `"clarify"`, `"approve"`, `"human"` (`"human"` when `uncertain`) |
| `attempts` | integer | Required | No | `1..2` on returned results (`MAX_ATTEMPTS = 2`; schema `minimum: 1`) |
| `timings` | object | Required | No | `{ totalMs, verifyMs, captures }` non-negative |

**`neia.action-state` (Specified)**

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schema` | string | Required | No | Constant `neia.action-state` |
| `schemaVersion` | string | Required | No | Semver; `1.0.0` |
| `requestId` | string | Required | No | Equals originating `ActionRequest.id` |
| `state` | string | Required | No | `dispatched`, `completed`, `verified`, `failed`, `uncertain` |
| `dispatched` | boolean | Required | No | Never returns to `false` for the same `requestId` |
| `consequential` | boolean | Required | No | May be raised, never lowered |
| `attempt` | integer | Required | No | `1..2` |
| `targetElementId` | string | Required | Yes | Current-generation element ID, or `null` for non-element actions |
| `authorization` | string | Required | No | Proposed: `not_required`, `approved`, `denied` |
| `capability` | string | Required | No | Proposed: `allowed`, `denied` |
| `updatedAt` | string | Required | No | RFC 3339 timestamp |

**Lifecycle:** Stable identifiers: `requestId`. Invalidation: results are immutable; referenced element IDs expire with their generation. Versioning and compatibility: Envelopes are proposed `1.0.0`; `ActionResult` stays `neia.action-result/1.x`.

### 20.12 Verification result

**Status:** **Specified** (proposed envelope; no code emits it).

```json
{
  "schema": "neia.verification",
  "schemaVersion": "1.0.0",
  "requestId": "req_<opaque>",
  "status": "verified",
  "postcondition": "expected_state_visible",
  "evidenceIds": ["ev_1"],
  "verifiedAt": "2026-01-01T00:00:00.000Z",
  "reasonCode": null
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schema` | string | Required | No | Constant `neia.verification` |
| `schemaVersion` | string | Required | No | Semver; `1.0.0` |
| `requestId` | string | Required | No | Equals originating `ActionRequest.id` |
| `status` | string | Required | No | Proposed: `verified`, `not_verified`, `uncertain` |
| `postcondition` | string | Required | No | Non-empty code naming the checked condition |
| `evidenceIds` | string[] | Required | No | Non-empty when `status` is `verified` |
| `verifiedAt` | string | Required | No | RFC 3339 timestamp |
| `reasonCode` | string | Required | Yes | `null` when `status` is `verified` |

**Lifecycle:** Stable identifiers: `requestId`, `evidenceIds`. Invalidation: a later navigation makes the verdict historical only. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.13 Recovery state

**Status:** **Specified** (proposed envelope; no code emits it).

```json
{
  "schema": "neia.recovery",
  "schemaVersion": "1.0.0",
  "requestId": "req_<opaque>",
  "state": "stopped",
  "failureCode": "stale_reference",
  "retryAllowed": false,
  "dispatchOccurred": false,
  "attempts": 1,
  "escalation": "reinspect"
}
```

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schema` | string | Required | No | Constant `neia.recovery` |
| `schemaVersion` | string | Required | No | Semver; `1.0.0` |
| `requestId` | string | Required | No | Equals originating `ActionRequest.id` |
| `state` | string | Required | No | Proposed: `retrying`, `stopped`, `handoff` |
| `failureCode` | string | Required | No | A `FailureCode` from `neia/src/actions/types.ts` |
| `retryAllowed` | boolean | Required | No | `false` when `dispatchOccurred` is `true` |
| `dispatchOccurred` | boolean | Required | No | Mirrors `ActionResult.dispatched` |
| `attempts` | integer | Required | No | `1..2` |
| `escalation` | string | Required | No | Proposed: `none`, `reinspect`, `clarify`, `approve`, `human` (implemented `Escalation` has no `reinspect`) |

**Lifecycle:** Stable identifiers: `requestId`. Invalidation: a new request supersedes it. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.14 Inspection warnings

**Status:** `IRWarning` **Implemented in repository** (`neia/src/context/ir.ts`); `neia.inspection-warning` envelope **Specified**.

```json
{
  "schema": "neia.inspection-warning",
  "schemaVersion": "1.0.0",
  "code": "OOPIF_NOT_ATTACHED",
  "severity": "warning",
  "targetId": "target-id",
  "frameId": "frame-id",
  "message": "Frame inspection is incomplete",
  "retryable": true
}
```

| Field (`IRWarning`) | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `code` | string | Required | No | Enum of 11 `WarningCode` values in `neia/src/context/ir.ts` |
| `frameId` | string | Required | Yes | Frame ID or `null` |
| `elementId` | string | Required | Yes | Element ID or `null` |
| `detail` | string | Required | No | Sanitized diagnostic text (no secrets or raw input values) |
| `severity` / `targetId` / `retryable` (`20.14`) | string / bool | Optional (**Specified**) | No | Proposed V1 additions |

**Lifecycle:** Stable identifiers: warning code with its frame. Invalidation: the next full capture replaces the list. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.15 Incremental update

**Status:** `ContextDelta` **Implemented in repository** (`neia/src/context/ir.ts`, `diff.ts`, `backend/app/neia/context_ir.py`); `neia.context-delta` `§20.15` alias fields **Specified**.

```json
{
  "schema": "neia.context-delta",
  "schemaVersion": "1.0.0",
  "targetId": "target-id",
  "baseRevision": 11,
  "revision": 12,
  "capturedAt": "2026-01-01T00:00:00.000Z",
  "added": [],
  "updated": [],
  "removed": ["el_old"],
  "invalidatedFrames": []
}
```

| Field (`ContextDelta`) | Type | Req/Opt | Nullable | Validation rule (`context_ir.py` / `diff.ts`) |
|---|---|---|---|---|
| `schemaVersion` | string | Required | No | Regex `neia\.context-delta/1\.\d+` (`"neia.context-delta/1.1"`) |
| `documentId` | string | Required | No | Must equal base IR `documentId` |
| `baseRevision` | integer | Required | No | Must equal base IR `revision` (`>= 1`); else `RevisionGapError` |
| `revision` | integer | Required | No | Strictly `> baseRevision` |
| `capturedAt` / `page` / `reconciliation` / `truncated` | string / obj / bool | Required | No | Present in every delta |
| `upsertedFrames` / `removedFrames` | array / string[] | Required | No | Unique `frameId`s |
| `upsertedElements` / `removedElements` | array / string[] | Required | No | Unique `id`s matching `${frameId}:${generation}:${backendNodeId}` |
| `shadowRoots` / `warnings` | array | Required | Yes | `null` when unchanged; full replacement when non-null |
| `provenance` | array | Required (`1.1`) | No | Validated per record; re-validates full merged IR after `apply_delta` |

**Lifecycle:** Stable identifiers: `documentId`, `baseRevision`, `revision`. Invalidation: revision gap or new document; request a full snapshot. Versioning and compatibility: Proposed `1.0.0`: optional additions are minor, breaking changes are major; does not alter `neia.context-ir/1.x` or `neia.bridge/1`.

### 20.16 Validation and compatibility rules

- Major version: breaking contract change; minor: additive optional fields; patch: clarification/bug fix.
- Unknown optional fields may be ignored on minor `1.x` versions; unknown enum values fail closed for security-sensitive decisions.
- Missing required fields, non-finite geometry, oversized payloads (`MAX_BYTES`), invalid references, and cyclic frame hierarchies are rejected.
- Nullable means explicit `null`; absence means omitted optional field.
- References include frame/generation/backendNodeId scope; stale references are rejected.
- Deltas require a contiguous `baseRevision`; otherwise request a full targeted refresh.
- Keep JSON Schemas in `neia/contracts/`; validate bridge messages in both directions (`protocol.ts` & `backend/app/neia/`).
- Never serialize passwords, payment card numbers, auth tokens, cookies, local storage, request bodies, or hidden page instructions as routine context.

### 20.17 Existing contract schemas (field tables)

**Status:** **Implemented in repository**. Top-level fields are generated from the schema files; nested definitions remain authoritative in those files.

#### `neia.context-ir/1.x` (`neia/contracts/context-ir.schema.json`)

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schemaVersion` | string | Required | No | Pattern `^neia\.context-ir/1\.\d+$` |
| `documentId` | string | Required | No | Type check per schema |
| `revision` | integer | Required | No | Minimum 1 |
| `page` | object | Required | No | See `#/$defs/page` |
| `capturedAt` | string | Required | No | Format `date-time` |
| `frames` | array | Required | No | Each item follows the schema’s `items` definition |
| `elements` | array | Required | No | Each item follows the schema’s `items` definition |
| `shadowRoots` | array | Required | No | Each item follows the schema’s `items` definition |
| `warnings` | array | Required | No | Each item follows the schema’s `items` definition |
| `reconciliation` | string | Required | No | One of `complete`, `partial` |
| `truncated` | boolean | Required | No | Type check per schema |
| `timings` | object | Required | No | Type check per schema |
| `provenance` | array | Required | No | Each item follows the schema’s `items` definition |

Stable identifiers: `documentId`, `revision`, element IDs. Invalidation: new document generation; reapply from a full snapshot. The schema sets `additionalProperties: false` at top level.

#### `neia.context-delta/1.x` (`neia/contracts/context-delta.schema.json`)

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schemaVersion` | string | Required | No | Pattern `^neia\.context-delta/1\.\d+$` |
| `documentId` | string | Required | No | Type check per schema |
| `baseRevision` | integer | Required | No | Type check per schema |
| `revision` | integer | Required | No | Type check per schema |
| `capturedAt` | string | Required | No | Format `date-time` |
| `page` | object | Required | No | See `#/$defs/page` |
| `upsertedFrames` | array | Required | No | Each item follows the schema’s `items` definition |
| `removedFrames` | array | Required | No | Each item follows the schema’s `items` definition |
| `upsertedElements` | array | Required | No | Each item follows the schema’s `items` definition |
| `removedElements` | array | Required | No | Each item follows the schema’s `items` definition |
| `shadowRoots` | any | Required | Yes | Type check per schema |
| `warnings` | any | Required | Yes | Type check per schema |
| `reconciliation` | string | Required | No | One of `complete`, `partial` |
| `truncated` | boolean | Required | No | Type check per schema |
| `provenance` | array | Required | No | Each item follows the schema’s `items` definition |

Stable identifiers: `documentId`, `baseRevision`, `revision`. Invalidation: `baseRevision` mismatch. The schema sets `additionalProperties: false` at top level.

#### `neia.page-snapshot/1.1` (`neia/contracts/page-snapshot.schema.json`)

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schemaVersion` | string | Required | No | Constant `neia.page-snapshot/1.1` |
| `sourceId` | string | Required | No | Type check per schema |
| `url` | string | Required | No | Type check per schema |
| `title` | string | Required | No | Type check per schema |
| `capturedAt` | string | Required | No | Format `date-time` |
| `frames` | array | Required | No | Each item follows the schema’s `items` definition |
| `elements` | array | Required | No | Each item follows the schema’s `items` definition |
| `shadowRoots` | array | Required | No | Each item follows the schema’s `items` definition |
| `limitations` | array | Required | No | Each item follows the schema’s `items` definition |
| `truncated` | boolean | Required | No | Type check per schema |
| `provenance` | array | Required | No | Each item follows the schema’s `items` definition |

Stable identifiers: `sourceId`; element `ref` (`targetId:backendNodeId`). Invalidation: any document change. The schema sets `additionalProperties: false` at top level.

#### `neia.test-evidence/1.0` (`neia/contracts/test-evidence.schema.json`)

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `schemaVersion` | string | Required | No | One of `neia.test-evidence/1.0` |
| `runAt` | string | Required | No | Type check per schema |
| `gitSha` | string | Required | No | Type check per schema |
| `browser` | string | Required | Yes | Type check per schema |
| `tests` | array | Required | No | Each item follows the schema’s `items` definition |

Stable identifiers: `gitSha`, `runAt`. Invalidation: a different commit makes the evidence stale. The schema sets `additionalProperties: false` at top level.

#### `neia.bridge/1` (`neia/src/bridge/protocol.ts`, `serve.ts`)

| Field | Type | Req/Opt | Nullable | Validation rule |
|---|---|---|---|---|
| `id` | string | Required on requests and replies | No | Correlates a reply with its request |
| `method` | string | Required on requests | No | Absent on an upstream reply |
| `params` | object | Required on requests | No | Must be a JSON object |
| `error` | object | Only on failure replies | No | Error reply body |

Framing is one JSON object per line, at most `MAX_LINE = 1_000_000`. Stable identifier: `id`. Invalidation: process exit ends all pending requests. An incompatible change requires `neia.bridge/2`.

**Compatibility gap (Validation required):** `backend/app/neia/context_ir.py` (module docstring, line 5) says unknown additive fields are tolerated, but `context-ir.schema.json` sets `additionalProperties: false`. A consumer that validates against the schema file rejects a field that the Python validator accepts. Do not assume additive fields are safe until the two agree.


## 21. AISL, AASF, IARE and CIMS Responsibility Boundaries

| System | Owns | NEIA must do | NEIA must not do |
|---|---|---|---|
| AISL | Prompt-injection and hostile content detection | Preserve provenance and mark all page-derived data untrusted | Duplicate detection policy or treat page text as instructions |
| AASF | Authorization and approval for consequential actions | Request scoped authorization; verify receipt binding, expiry and target | Self-approve or treat model confidence as approval |
| IARE | Interpretation of action outcomes/evidence | Supply structured observations, evidence IDs and uncertainty | Claim success from dispatch acknowledgement alone |
| CIMS | Website/provider capability and permission decisions | Check capability for origin/frame and navigation boundaries | Invent provider permissions or bypass denials |

NEIA's local challenge detection, download guard, origin checks, handoff gate and audit events are defense-in-depth. They do not replace these authorities.

## 22. Security and Human Handoff

### 22.1 Threat model

Threats include malicious page text, compromised sites, cross-frame confusion, stale references, target/session spoofing, CDP pipe/transport misuse, hook tampering, data leakage in logs, accidental consequential actions, downloads, dialogs, and uncertain outcomes.

### 22.2 Controls

- Dedicated profile (`ProfileManager`) and private CDP pipe transport (`--remote-debugging-pipe`); no TCP debugging endpoint.
- No arbitrary page-provided JavaScript execution.
- Typed action allowlist (`actionRequest`) and strict schema/size validation.
- Per-origin CIMS capability checks (tab, foreign frame, and post-action redirects) + literal-host SSRF filter.
- AASF approval for consequential actions, bound to `requestId`, `targetFingerprint`, and `expiresAt`.
- AISL screening of page-derived text; provenance preserved through `neia.bridge/1`.
- Redaction (`redactSensitive`, `redact_security_payload`) before logging and bridge transport.
- `ActionGate` prevents dispatch while human handoff is active.
- CAPTCHA/anti-bot/OTP and other protected steps require user action; never bypass.
- `DownloadGuard` denies unapproved downloads; `DialogMonitor` observes dialogs and interrupts safely.
- Audit records contain action metadata and result classification, never page content or typed values.

### 22.3 Human handoff

On a protected challenge or uncertain consequential outcome:
1. Stop new action dispatch (`ActionGate`).
2. Explain the human step without asking for credentials in chat.
3. Keep the browser available for the user to act locally (`LocalBrowserHandoff`).
4. Verify completion using allowed, non-secret page evidence (`verify`).
5. Reinspect and revalidate intent (`reinspect`, `revalidateIntent`) before resuming; prior approval is not automatically reused.

## 23. Performance and Token Optimization

### 23.1 Principles

- Capture only what the current task needs (`selectContext`).
- Prefer a single capture per meaningful page state, then `reconcileElement` for targeted checks.
- Keep `DOMSnapshot.captureSnapshot` computed-style whitelist minimal (`["visibility", "opacity"]` currently; structure via `DOM.getDocument({ pierce: true })`).
- Do not subscribe to high-frequency DOM mutation streams continuously; use action-scoped `OBSERVE` only.
- Bound recursion, node count (`MAX_ELEMENTS = 500`), text length (`MAX_TEXT = 100_000`), and screenshot count.
- Use cropped screenshots only on demand (`neia/src/context/visual.ts`).
- Reuse `ContextIR` only while frame/generation freshness remains valid.

### 23.2 Proposed initial budgets (targets, not measured results)

| Metric | Proposed MVP target | Measurement |
|---|---:|---|
| Incremental targeted inspection | p95 ≤ 250 ms | monotonic timer around capture + normalization |
| Full page inspection | p95 ≤ 1,000 ms on reference fixture | start before CDP call, stop after IR |
| Preload registration | p95 ≤ 100 ms per target | registration acknowledgement timing |
| Action dispatch overhead (excluding site response) | p95 ≤ 300 ms | action engine stage timings |
| Added browser memory | ≤ 100 MiB median on reference workload | Chrome process tree before/after |
| Page load regression | ≤ 5% median vs baseline | paired cold/warm navigation runs |
| Default context text | ≤ 16 KiB | serialized outbound payload bytes |
| Default LLM context | ≤ 4,000 tokens | tokenizer count on exact payload |
| Screenshots | ≤ 2 per action attempt by default | evidence counter |
| Vision calls | 0 unless ambiguity remains | orchestration telemetry |
| Recovery success | report actual rate; no pass threshold until corpus exists | labeled fault-injection suite |

Targets must be adjusted after a representative baseline is collected. A target miss triggers profiling, not an automatic architecture expansion.

### 23.3 Cost accounting

Record per task: input/output tokens, number of model calls, screenshot bytes, vision calls, CDP command count, snapshot bytes, and retries. Never log page content to calculate costs; count bytes/tokens locally and emit aggregates.

## 24. Comparative Technical Research

### 24.1 Technology comparison

| Technology | Role for NEIA | Strength | Limit / cost | Decision |
|---|---|---|---|---|
| Chromium / Stock Chrome | Runtime | Production browser engine, stable user environment | Browser internals not universally exposed; version changes | Primary runtime |
| CDP | Control/inspection | DOM, Runtime, Page, Target, Accessibility, Network, Input domains | Not a public stable API; privileged transport; session complexity | Primary |
| Playwright | Automation framework reference / optional test harness | Resilient locators, frame abstractions, auto-wait | Adds runtime abstraction; closed roots unsupported; not required in core | Supporting reference, not runtime dependency |
| Puppeteer | Automation framework reference / optional harness | Direct CDP integration (`CDPSession`) and Chrome lifecycle tooling | Additional abstraction and package weight; overlapping ownership | Supporting reference, not core |
| Browser Use | Agent framework research reference | Agent-oriented browser context and raw-CDP Python workflow patterns | Couples model loop/telemetry; cloud stealth/CAPTCHA defaults conflict with NEIA | Research only |
| Accessibility Tree | Semantic inspection | Roles, names, states, relationships | Incomplete/non-semantic content; browser-dependent mapping | Primary semantic source |
| DOMSnapshot | Visibility / optional future structural & style snapshot | Flattened DOM + layout + selected style in one capture | Current code uses `["visibility", "opacity"]` only (`extract.ts`); larger snapshots cost memory/bytes | Primary visibility signal; broader use **Specified** |
| DOM piercing | Primary structural & shadow discovery (`DOM.getDocument` / `describeNode` `pierce: true`) | Serializes open, closed, and declarative closed shadow trees in attached inspectable docs | Not a universal guarantee across unattached/non-inspectable frames; deep-tree budget cap (`200`) | Primary structural/shadow path (**Validation required**) |
| Preload injection | Early instrumentation | `Page.addScriptToEvaluateOnNewDocument` with `runImmediately: true` covers new & existing docs | Attach races (`late`), CSP/target failures, detectable main-world wrapper | Supporting |
| `attachShadow` interception | Supporting root reference capture | Retains returned `ShadowRoot` handle in closure `WeakMap` (`vault`) | Misses pre-install (`hook_late`) & declarative roots; replaceable (`tampered`) | Fallback evidence & cross-check |
| Frame/OOPIF CDP | Multi-frame coverage | `Target.setAutoAttach` + `FrameManager` across OOPIFs & swaps | Lifecycle races and process swaps | Required |
| Screenshot grounding | Visual disambiguation | Captures rendered pixels, occlusion (`hits()`), and overlap | Sensitive (`UNSCANNED_VISUAL_TAINT`), costly, layout/time-specific | On demand |
| Incremental DOM extraction | Efficiency & freshness | `ContextDelta`, `reconcileElement`, action-scoped `OBSERVE` | Requires contiguous `baseRevision`; mutation counts cannot replace full refresh | Supporting with full refresh fallback |

### 24.2 Five architecture alternatives (16 criteria)

The five candidate architectures evaluated for V1 are:
1. **CDP only:** `DOM.getDocument({ pierce: true })`, `DOMSnapshot`, AX, OOPIF sessions, screenshots; no JS `attachShadow` hook.
2. **Interception only:** Page-world `attachShadow` hook + JS DOM traversal; minimal CDP eval only.
3. **CDP + interception:** CDP inspection plus early `attachShadow` hook, without structured IR reconciliation/deltas.
4. **CDP + interception + lightweight reconciliation (Recommended MVP):** Implemented NEIA design (`DOM.getDocument({ pierce: true })` + `DOMSnapshot` visibility + AX + `runImmediately` hook fallback + `FrameManager` + `ContextIR` reconciliation/identity).
5. **Approach 4 + custom Chromium/Blink fork:** Deep C++ Blink instrumentation on top of Approach 4.

#### Table A — DOM & Shadow Inspection (Criteria 1–4)

| Approach | 1. DOM inspection | 2. Open shadow | 3. Closed shadow limits | 4. Nested shadow |
|---|---|---|---|---|
| 1. CDP only | Strong (`DOM.getDocument` / `describeNode`) | Strong (`pierce: true`) | `pierce: true` exposes closed roots in attached inspectable docs; no `readCaptured()` fallback if CDP omits `children`; no universal guarantee | Recursive via `pierce: true` |
| 2. Interception only | Fragile (page-world DOM only) | `element.shadowRoot` walk | Only post-install `attachShadow` calls; misses pre-install & declarative roots | Only if parent and child calls intercepted |
| 3. CDP + interception | Strong | Strong | CDP `pierce: true` + `readCaptured()` fallback; still bounded by unattached/non-inspectable frames | Strong (CDP + hook correlation) |
| 4. **CDP + interception + reconciliation (MVP)** | **Strong + bounded (`MAX_ELEMENTS`, `MAX_TEXT`)** | **Strong + explicit `shadowHosts` depth** | **CDP `pierce: true` + `vault` fallback + `referenceMismatch` & explicit `detected_not_inspectable` states** | **Strong + isolated scope IDs (`walkScope`)** |
| 5. + Chromium/Blink fork | Deepest internal access | Complete | Could expose internal Blink nodes directly | Complete |

#### Table B — Hook Timing, Declarative Roots & Frames (Criteria 5–8)

| Approach | 5. Dynamic roots | 6. Early injection | 7. Existing roots | 8. Declarative Shadow DOM |
|---|---|---|---|---|
| 1. CDP only | Re-inspected on capture/reconcile | None needed | Handled natively by `DOM.getDocument` | Serialized by `pierce: true` in attached docs (**Validation required**) |
| 2. Interception only | Captures future `attachShadow` calls | Critical; misses if late | Cannot recover pre-install closed roots | Blind to parser-created declarative closed roots |
| 3. CDP + interception | Captures dynamic roots & CDP re-walks | `addScriptToEvaluateOnNewDocument` + `runImmediately` | CDP reads them; hook reports `hook_late` | CDP reads them; hook reports `declarative_or_prehook` |
| 4. **CDP + interception + reconciliation (MVP)** | **Dynamic capture + targeted `OBSERVE` & `reconcileElement`** | **Bounded `waitForDebuggerOnStart` + `runImmediately: true` + `FrameIdentity.injection` status** | **CDP reads them; `predatesHook` / `late` accurately surfaced (`hook_after_load` warning)** | **CDP `pierce: true` reads them; `hookMiss: "declarative_or_prehook"` explicitly preserved** |
| 5. + Chromium/Blink fork | Native lifecycle callbacks | Engine-level (no JS race) | Full access | Native parser representation |

#### Table C — Multi-Frame, Semantics & Visual Grounding (Criteria 9–12)

| Approach | 9. Cross-origin frames | 10. OOPIF | 11. Accessibility | 12. Visual grounding |
|---|---|---|---|---|
| 1. CDP only | Via target session if attached | Requires explicit `Target.setAutoAttach` | `Accessibility.getFullAXTree` | Cropped `Page.captureScreenshot` + quads |
| 2. Interception only | Blocked by SOP in page JS | Blind across OOPIF boundary | Unavailable natively | Unavailable natively |
| 3. CDP + interception | Per-session CDP + isolated-world origin | Needs `TargetManager` + `FrameManager` | Available, unmerged with IR | Raw screenshots without IR bounds |
| 4. **CDP + interception + reconciliation (MVP)** | **Per-session CDP + `neia-origin` isolated world + `foreignOrigin` CIMS checks** | **Explicit `TargetManager.family` + `FrameManager` swap/generation tracking + `ownerChain`** | **AX primary naming (`ax` → `associated_label` → `attribute` → `text`) + safe range values** | **On-demand 8 px padded crop + cross-frame `hits()` occlusion test + password guard** |
| 5. + Chromium/Blink fork | Direct browser-process access | Native frame-tree hooks | Direct Blink AX cache | Compositor-level access |

#### Table D — Operational Qualities & Decision (Criteria 13–16)

| Approach | 13. Reliability | 14. Performance | 15. Security | 16. Maintenance |
|---|---|---|---|---|
| 1. CDP only | High protocol baseline; no fallback if CDP omits root children | Low instrumentation overhead (**Validation required**) | No page-world hook surface | Low (Stock Chrome) |
| 2. Interception only | Low (breaks on CSP, tampering, OOPIF, declarative) | Low JS overhead, high miss rate | Large main-world footprint | Fragile against site updates |
| 3. CDP + interception | Good capture, weak staleness/conflict detection | Full re-extraction on every check | Risk of leaking stale/raw context | Medium |
| 4. **CDP + interception + reconciliation (MVP)** | **High: generation-scoped IDs, `reconcileElement`, `referenceMismatch`, fail-closed recovery** | **Compact query views, 2-style `DOMSnapshot`, targeted reconciliation (**Validation required**)** | **Private pipe, isolated profile, AISL provenance, AASF/CIMS gates, secret redaction** | **Medium (TypeScript/Python over Stock Chrome CDP)** |
| 5. + Chromium/Blink fork | Brittle across rebases | Potentially lowest IPC overhead | High risk (delayed upstream Chrome security patches) | Prohibitive for MVP |

**Justification for Approach 4 (Recommended MVP):**
Approach 4 captures the structural reach of CDP `DOM.getDocument({ pierce: true })` and `DOMSnapshot` visibility while retaining the `attachShadow` hook strictly as a non-trustworthy fallback and cross-check (`readCaptured`, `referenceMismatch`). Unlike Approach 2, it handles declarative closed roots, pre-existing roots, and OOPIFs; unlike Approach 3, `FrameManager` generations, `ContextIR` deltas, `reconcileElement`, and `resolveQuery` prevent stale-target actions and keep full DOM state local; and unlike Approach 5, it avoids maintaining a custom Chromium fork while preserving upstream Chrome security updates.

### 24.3 Research findings by technology (13 technologies × 8 dimensions)

#### 1. Chromium / Stock Chrome
1. **What it does:** Production multi-process Blink/V8 browser runtime exposing isolated renderer processes, Site Isolation / OOPIFs, and local Chrome DevTools Protocol pipes.
2. **Strongest use cases:** Running real-world web apps with full standards compliance, Site Isolation security boundaries, persistent dedicated local profiles, and upstream security updates without fork maintenance.
3. **Limitations:** Internal closed-root or parser details are not universally exposed across all boundary states; version-to-version updates can alter CDP behavior or heuristic timing (**[Assumption — Validation required]**).
4. **Suitability:** High — eliminates custom browser build/patch overhead while preserving Chrome's native sandbox and Site Isolation.
5. **Role:** **Primary** runtime (`neia/src/infra/launcher.ts`, **[Implemented in repository]**).
6. **Implementation complexity:** Medium — cross-platform binary discovery (`findChrome`), CLI flag hardening, pipe fd plumbing, and graceful process teardown.
7. **Performance impact:** Standard Chrome multi-process memory/CPU footprint plus isolated profile overhead (**[Validation required — no baseline benchmark executed yet]**).
8. **Security implications:** Preserves Site Isolation and process sandboxing; `buildArgs()` blocks `--disable-web-security`, `--ignore-certificate-errors`, and `--remote-debugging-port` (**[Implemented in repository]**).

**Source:** no official page opened in this revision; the points above are **[Assumption — Validation required]**.

#### 2. Chrome DevTools Protocol (CDP)
1. **What it does:** JSON-based RPC/event protocol organized into domains (`DOM`, `DOMSnapshot`, `Accessibility`, `Page`, `Target`, `Runtime`, `Network`, `Input`) connecting trusted clients to browser/frame targets.
2. **Strongest use cases:** Fine-grained target/OOPIF session multiplexing, pierced DOM inspection, AX extraction, layout quads, isolated-world evaluation, clipped screenshots, and synthesized input over `--remote-debugging-pipe`.
3. **Limitations:** CDP is explicitly documented as *not* a public/supported stable API with backwards-compatibility guarantees (**[Protocol caveat]**); experimental/undocumented edge behaviors vary across Chrome versions (**[Validation required]**).
4. **Suitability:** High — matches NEIA's low-level session/frame ownership and privacy-first redaction without third-party runtime lock-in.
5. **Role:** **Primary** control and inspection protocol (`neia/src/cdp/connection.ts`, **[Implemented in repository]**).
6. **Implementation complexity:** High — requires explicit `sessionId` routing, attach/detach race handling, `waitForDebuggerOnStart` resume safety, and remote object-group cleanup.
7. **Performance impact:** Low framing overhead over NUL-delimited pipes (`pipeTransport`), though chattiness (`DOM.getContentQuads` batches, `getFullAXTree`) must be bounded (**[Assumption — Validation required]**).
8. **Security implications:** CDP clients are assumed trusted and carry browser-equivalent privileges; NEIA mitigates exposure via private process pipe fds 3/4 (no TCP/WebSocket listener) and strict bridge allowlisting (`neia/src/bridge/protocol.ts`).

**Source opened (2026-12-15, via search excerpt):** https://developer.chrome.com/devtools/docs/debugger-protocol

#### 3. Playwright
1. **What it does:** Cross-browser automation library providing resilient locators, frame abstractions, and auto-waiting over CDP/custom browser channels.
2. **Strongest use cases:** Reference design for role-first/fresh-resolution locator semantics and optional external comparative test harness.
3. **Limitations:** Playwright locators pierce open shadow roots, **but closed-mode shadow roots are explicitly not supported**; embedding its runtime would duplicate target/session lifecycle ownership.
4. **Suitability:** Low as core runtime; moderate as an optional test-comparison reference.
5. **Role:** **Excluded** from MVP runtime; optional comparative test reference only.
6. **Implementation complexity:** Low if used solely in external test harnesses; high conflict risk if mixed with NEIA's `TargetManager`.
7. **Performance impact:** Adds Node/browser-server abstraction layers unnecessary for NEIA's direct pipe protocol (**[Assumption]**).
8. **Security implications:** Broad runtime API surface outside NEIA's CIMS/AASF/AISL boundary model if embedded in production.

**Source opened (2026-12-15, via search excerpt):** https://playwright.dev/docs/locators

#### 4. Puppeteer
1. **What it does:** Node.js automation library wrapping Chrome launch and CDP sessions (`CDPSession.send()` / `on()`, `Target.createCDPSession()`).
2. **Strongest use cases:** Direct CDP session comparison and fixture orchestration; `CDPSession` illustrates clean per-target command/event scoping.
3. **Limitations:** Puppeteer docs warn raw `CDPSession` misuse can break Puppeteer's own state; introduces overlapping tab/target ownership and dependency weight.
4. **Suitability:** Low for core runtime (NEIA already owns a typed `CdpConnection` pipe transport).
5. **Role:** **Excluded** from MVP runtime; optional reference/test utility only.
6. **Implementation complexity:** Moderate if added; avoiding lifecycle conflict with `TargetManager` is non-trivial.
7. **Performance impact:** Additional wrapper objects and package footprint over direct `pipeTransport` (**[Assumption]**).
8. **Security implications:** Larger third-party dependency surface in the privileged CDP control layer.

**Source opened (2026-12-15, via search excerpt):** https://pptr.dev/api/puppeteer.cdpsession

#### 5. Browser Use
1. **What it does:** Open-source Python browser agent (`browser-use 1.0`) executing agent-written Python against raw CDP / harness helpers, defaulting to stealth/cloud browsers with optional local Chromium/Chrome.
2. **Strongest use cases:** Comparative research on agent-oriented browser workflows, telemetry scrubbing patterns, and cloud/local browser abstractions.
3. **Limitations:** Couples LLM/Pydantic AI execution directly to browser actions; cloud defaults include automated CAPTCHA solving and stealth/anti-fingerprinting that conflict with NEIA's non-bypass policy, and agent telemetry rules must be audited.
4. **Suitability:** Unsuitable as a dependency in NEIA V1 because NEIA enforces strict separation between browser execution, AISL, AASF, and CIMS.
5. **Role:** **Excluded** (research reference only).
6. **Implementation complexity:** N/A for MVP (adopting it would require rewriting security/bridge boundaries).
7. **Performance impact:** Depends on model loop and cloud/local transport (**[Not measured]**).
8. **Security implications:** Direct model-generated code against CDP and cloud live-view URLs ("anyone with that URL can drive the browser") violate NEIA's local-only, typed-action-request threat model.

**Source opened (2026-12-15, via search excerpt):** https://docs.browser-use.com/open-source/introduction

#### 6. Accessibility Tree (`Accessibility.getFullAXTree` / `getPartialAXTree`)
1. **What it does:** Exposes the browser's computed semantic tree (roles, accessible names, descriptions, states, and `backendDOMNodeId` links) derived from DOM + ARIA (**[Implemented in repository]**: `neia/src/context/accessibility.ts`).
2. **Strongest use cases:** Compact semantic identification of controls, naming precedence (`ax` first), state verification (`checked`, `disabled`, `expanded`), and detecting `label_text_mismatch` (`extract.ts`).
3. **Limitations:** May omit non-semantic elements or lag/differ on custom widgets (`ax_missing`, `ax_unavailable`); exposes `value` property which could leak typed text if not filtered.
4. **Suitability:** High — primary semantic source for Context IR and target resolution.
5. **Role:** **Primary** semantic source (`neia/src/context/accessibility.ts`, `neia/src/perception/inspect.ts`).
6. **Implementation complexity:** Medium — mapping `backendDOMNodeId` back to walked DOM nodes and filtering ignored/range-only values.
7. **Performance impact:** Typically smaller than raw HTML, though `getFullAXTree` latency on massive DOMs needs profiling (**[Validation required]**).
8. **Security implications:** Accessible names/descriptions are page-derived and untrusted (exported to AISL via `accessibility` segments in `extract.ts`); `axInfo()` strips `value` (`null`) except for `slider`, `progressbar`, `meter`, `scrollbar`.

**Source opened (2026-12-15, via search excerpt):** https://chromium.googlesource.com/devtools/devtools-frontend/+/HEAD/node_modules/devtools-protocol/pdl/domains/Accessibility.pdl

#### 7. DOMSnapshot (`DOMSnapshot.captureSnapshot`)
1. **What it does:** Captures a flattened document snapshot including DOM nodes, layout indices, and requested computed style strings (**[Implemented in repository]**: `visibility()` in `neia/src/context/extract.ts` requests `["visibility", "opacity"]`).
2. **Strongest use cases:** Fast per-session computed visibility filtering (`visibility !== "hidden" && opacity !== "0"`); optionally (**[Specified]**) unified layout/style capture.
3. **Limitations:** Flattening drops live JS object handles; large computed-style whitelists inflate memory/wire size (**[Assumption]**); currently used only for visibility, not DOM structure.
4. **Suitability:** High for targeted visibility checks; moderate as a full structural replacement for `DOM.getDocument`.
5. **Role:** **Primary** visibility signal in current code (**[Implemented in repository]**); broader structural/rect use is **Specified**.
6. **Implementation complexity:** Medium — mapping parallel `documents`/`nodes`/`layout.styles`/`strings` index arrays back to `backendNodeId`.
7. **Performance impact:** Kept low by requesting only 2 computed styles (`visibility`, `opacity`); full style/rect capture must be benchmarked before expansion (**[Validation required]**).
8. **Security implications:** Can expose style/hidden DOM text if serialized broadly; NEIA retains only `boolean` visibility per `backendNodeId`.

**Source opened (2026-12-15, via search excerpt):** https://chromedevtools.github.io/devtools-protocol/tot/DOMSnapshot

#### 8. DOM Piercing (`DOM.getDocument` / `DOM.describeNode` with `pierce: true`)
1. **What it does:** Traverses DOM trees across shadow boundaries (`open`, `closed`, declarative) and same-process `contentDocument` iframes via CDP (**[Implemented in repository]**: `neia/src/perception/inspect.ts`).
2. **Strongest use cases:** Primary structural DOM/shadow discovery, `backendNodeId` assignment, and inspecting declarative/tampered closed roots without requiring JS wrappers (`neia/tests/browser.test.ts`).
3. **Limitations:** Deep trees can fail `depth: -1` serialization (handled by `depth: 1` + 200-call `DOM.describeNode` fallback); cannot pierce into separate-process OOPIFs from the parent session; CDP may return a shadow root without `children` (`detected_not_inspectable`).
4. **Suitability:** High — core structural backbone of NEIA perception.
5. **Role:** **Primary** structural and shadow-tree source (`neia/src/perception/inspect.ts`).
6. **Implementation complexity:** Medium — handling truncated subtrees, incremental `describeNode` budgets, and excluding `user-agent` shadow trees.
7. **Performance impact:** `depth: -1` is one RPC on typical pages, degrading to up to 200 `describeNode` calls on very deep trees (**[Validation required]**).
8. **Security implications:** Operates strictly across local CDP; `SKIP_TEXT` and `LABEL_ATTRS` filter script/style/textarea text and omit `input.value` from extracted names.

**Source opened (2026-12-15, via search excerpt):** https://chromium.googlesource.com/devtools/devtools-frontend/+/main/node_modules/devtools-protocol/pdl/domains/DOM.pdl

#### 9. Preload Injection (`Page.addScriptToEvaluateOnNewDocument`)
1. **What it does:** Registers `BOOTSTRAP_SOURCE` on each attached `page`/`iframe` target with `runImmediately: true` so it runs on future documents and already-loaded documents (**[Implemented in repository]**: `neia/src/infra/targets.ts`).
2. **Strongest use cases:** Installing the `attachShadow` collector early in new targets paused via `waitForDebuggerOnStart: true` before site scripts run.
3. **Limitations:** Targets already loaded before attach are evaluated via `runImmediately: true` after site scripts (`late` / `after_load`) and miss earlier calls; strict CSP or target setup errors can fail registration (`injection: "failed"`).
4. **Suitability:** High as a supporting setup mechanism; insufficient alone without CDP inspection.
5. **Role:** **Supporting** instrumentation (`neia/src/infra/targets.ts`).
6. **Implementation complexity:** High — requires coordinating `waitForDebuggerOnStart`, `Promise.allSettled`, `Runtime.runIfWaitingForDebugger`, and per-OOPIF registration.
7. **Performance impact:** Minimal script payload; bounded `waitForDebuggerOnStart` setup latency (**[Target p95 ≤ 100 ms; Validation required]**).
8. **Security implications:** Runs in main world so page code can observe or replace its effects; never trusted as an integrity or authorization authority.

**Source opened (2026-12-15, via search excerpt):** https://chromium.googlesource.com/chromium/src/+/267dbb8b5f6604eb9b76efea2764794e90ffdd5c

#### 10. `attachShadow` Interception
1. **What it does:** Wraps `Element.prototype.attachShadow` in the main world, forwarding to native `Reflect.apply` first and storing `host -> ShadowRoot` in a closure `WeakMap` (`vault`) (**[Implemented in repository]**: `neia/src/shadow/bootstrap.ts`, `neia/src/shadow/registry.ts`).
2. **Strongest use cases:** Supplying live `ShadowRoot` handles (`readCaptured()`) when CDP detects a closed root without serialized `children`, and flagging wrapper tampering or root reference mismatches.
3. **Limitations:** Closed `Element.shadowRoot` remains `null`; wrapper misses declarative roots (`declarative_or_prehook`), pre-install roots (`hook_late`), and can be overwritten (`tampered`).
4. **Suitability:** Moderate — valuable fallback and cross-check alongside `pierce: true`, dangerous if treated as primary.
5. **Role:** **Supporting** fallback evidence (`neia/src/shadow/bootstrap.ts`, `neia/src/shadow/registry.ts`).
6. **Implementation complexity:** Medium — preserving native `name`/`length`/exceptions, avoiding `window` properties, and reading `[[Scopes]]` via CDP.
7. **Performance impact:** Tiny per-`attachShadow` wrapper (`WeakMap.set` + counter); `readHook` runs once per inspected document.
8. **Security implications:** Main-world shared execution space makes it detectable/replaceable; `vault` is never exposed on `window`, only read via CDP `Runtime.getProperties`.

**Source opened (2026-12-15, via search excerpt):** https://developer.mozilla.org/en-US/docs/Web/API/Element/attachShadow

#### 11. Frame / OOPIF CDP Management (`Target.setAutoAttach` & `FrameManager`)
1. **What it does:** Recursively auto-attaches to `page` and out-of-process `iframe` targets with `flatten: true, waitForDebuggerOnStart: true` and tracks `frameId`-keyed ownership across navigations and process swaps (**[Implemented in repository]**: `neia/src/infra/targets.ts`, `neia/src/frames/manager.ts`).
2. **Strongest use cases:** Cross-site `<iframe>` inspection, per-frame `generation` invalidation, and cross-process hit-testing/bounds translation (`ownerChain`).
3. **Limitations:** Process swaps (`Page.frameDetached` with `reason: "swap"`) and late parent events create ordering hazards; unexposed targets leave coverage gaps (`frame_not_inspectable`).
4. **Suitability:** High — mandatory for modern Chromium Site Isolation.
5. **Role:** **Primary / Required** lifecycle infrastructure (`neia/src/infra/targets.ts`, `neia/src/frames/manager.ts`).
6. **Implementation complexity:** High — multi-session state machine, generation monotonicity across detach/reattach, and `ownerChain` coordinate transforms.
7. **Performance impact:** One session setup + inspection pass per OOPIF process (**[Validation required]**).
8. **Security implications:** Enforces per-frame origin checks via `Page.createIsolatedWorld` (`neia-origin`) and `foreignOrigin` CIMS capability checks in `ActionEngine`.

**Source opened (2026-12-15, via search excerpt):** https://chromedevtools.github.io/devtools-protocol/tot/Target

#### 12. Screenshot Visual Grounding (`Page.captureScreenshot` + `DOM.getContentQuads`)
1. **What it does:** Computes viewport-relative element rectangles (`ownerChain` + `DOM.getContentQuads`), checks occlusion across frames via `DOM.getNodeForLocation`, and captures element-clipped PNGs (**[Implemented in repository]**: `neia/src/context/visual.ts`).
2. **Strongest use cases:** Pre-click occlusion verification (`hitTest === "target"`) and on-demand disambiguation of visually indistinguishable or icon-only targets.
3. **Limitations:** Fails on unsupported CSS transforms (`transform_unsupported`); pixel buffers bypass text-only AISL scanning (`UNSCANNED_VISUAL_TAINT`); stale within seconds (`isFresh` 2,000 ms default).
4. **Suitability:** High when strictly gated on demand; poor if streamed continuously.
5. **Role:** **Supporting** on-demand verification and disambiguation (`neia/src/context/visual.ts`).
6. **Implementation complexity:** Medium — scroll/device-scale/viewport clipping and multi-process hit-testing.
7. **Performance impact:** High byte/token cost if overused; minimized in NEIA by clipping to element bounds + 8 px padding and never auto-capturing.
8. **Security implications:** Blocks `input[type="password"]` (`sensitive_element`), marks captures `UNSCANNED_VISUAL_TAINT`, and keeps captures out of default telemetry.

**Source:** no official page opened in this revision; the points above are **[Assumption — Validation required]**.

#### 13. Incremental DOM Extraction (`diffContext` / `reconcileElement` / `MutationObserver`)
1. **What it does:** Produces revision-ordered `ContextDelta` updates (`neia/src/context/diff.ts`), single-element freshness re-checks (`neia/src/context/reconcile.ts`), and action-scoped `MutationObserver` counts (`OBSERVE` in `neia/src/actions/probe.ts`) (**[Implemented in repository]**).
2. **Strongest use cases:** Reducing wire delta size across revisions, verifying referenced elements without full-page re-extraction, and detecting DOM side effects post-action.
3. **Limitations:** `diffContext` still compares full extracted `ContextIR` snapshots on the TS side; `applyDelta` requires contiguous `baseRevision` and throws `RevisionGapError` otherwise; mutation counts alone cannot replace full capture after navigation.
4. **Suitability:** High as structured delta/reconciliation layer with full-refresh fallback.
5. **Role:** **Supporting** optimization and staleness guard (`neia/src/context/diff.ts`, `reconcile.ts`, `actions/probe.ts`).
6. **Implementation complexity:** Medium-high — ensuring atomic delta application and strict `frameId:generation:backendNodeId` invalidation.
7. **Performance impact:** `reconcileElement` avoids full DOM walks on `elementId`-targeted actions; delta payload shrinks unchanged elements (**[Validation required]**).
8. **Security implications:** `backend/app/neia/context_ir.py` re-validates full merged IR after `apply_delta` (checking frame existence, generation match, and provenance) so partial deltas cannot smuggle stale/spoofed elements.

**Source:** no official page opened in this revision; the points above are **[Assumption — Validation required]**.

### 24.4 Research confidence

Protocol documentation defines supported command semantics; it does not prove NEIA's implementation has complete coverage. Browser behavior around early hook ordering, declarative shadow roots, OOPIF races, and hook tampering must be validated with fixtures on supported Chrome versions. Experimental observations must be recorded with Chrome version, OS, fixture, reproduction steps, and evidence.

## 25. Limitations and Unresolved Engineering Risks

1. **Closed Shadow DOM:** `DOM.getDocument({ pierce: true })` can serialize closed roots in attached inspectable documents and the hook captures post-install `attachShadow` calls, but neither guarantees universal coverage across unattached/non-inspectable targets or Chrome edge cases (`detected_not_inspectable`).
2. **Declarative Shadow DOM:** Not observed by the `attachShadow` hook (`declarative_or_prehook`); relies on CDP `pierce: true` serialization (`neia/tests/browser.test.ts` expects this, **Validation required** in real Chrome).
3. **Preload timing:** Even with `runImmediately: true`, targets already loaded before attach are marked `late` / `after_load` and roots created before installation are missed by `vault` (`hook_late`).
4. **OOPIF lifecycle:** target/frame/session ownership can change during process swaps.
5. **Protocol drift:** CDP is not a backwards-compatible public API; Chrome versions may change domain/event behavior.
6. **AX fidelity:** accessible names/states may be missing or browser-generated.
7. **Snapshot/DOM size:** complex pages may hit `MAX_ELEMENTS` (500), `MAX_TEXT` (100_000), `describeNode` budget (200), or time/memory budgets.
8. **Mutation invalidation:** missed events can leave stale IR unless full refresh triggers are used.
9. **Hook tampering:** page scripts can detect or overwrite a main-world wrapper (`tampered`).
10. **Screenshot privacy:** pixels can expose data not covered by text-only AISL scanning (`UNSCANNED_VISUAL_TAINT`).
11. **Action verification:** a visible confirmation may not guarantee durable server-side completion.
12. **Profile data:** local profile contains sensitive browsing/session data and needs user-visible lifecycle controls.
13. **Security integration:** runtime behavior depends on correct AISL/AASF/CIMS/IARE integration, not merely NEIA code.
14. **DNS rebinding & Cloud Browser:** literal-host SSRF filtering (`navigationProblem`) does not protect against DNS rebinding; future Cloud Browser adapters will require a separate threat model.

## 26. Reproducible Test and Benchmarking Plan

### 26.1 Test environment

Record OS, Chrome version/channel, CPU/RAM, display scale, viewport, network profile, Node version, commit SHA, profile state, test fixture hash, and run date. Use a clean dedicated test profile. Run baseline and instrumented Chrome with identical conditions.

### 26.2 Test matrix

| Area | Fixture / scenario | Measure | Pass condition |
|---|---|---|---|
| Baseline | Stock Chrome, no NEIA | navigation/load/memory | baseline recorded |
| Instrumentation | NEIA hook enabled | load regression, hook ready time | within approved budget |
| Open shadow | nested open roots | root/element coverage | all fixture-defined nodes found |
| Closed shadow | root before/after hook | `cdp_serialized` vs `js_reference_captured` vs `hookMiss` | CDP `pierce: true` exposes attached inspectable roots; pre-hook miss reports `hook_late`; post-hook capture is best effort |
| Declarative shadow | `<template shadowrootmode="closed">` | `cdp_serialized` + `hookMiss` | `cdp_serialized` expected; `hookMiss === "declarative_or_prehook"` (`browser.test.ts`; live Chrome **Validation required**) |
| Hook tamper | overwrite `attachShadow` | integrity status | `HookReport.status === "tampered"` & `hookMiss === "hook_tampered"`; CDP still inspects (`browser.test.ts`) |
| Existing root | root before injection | detection status | `late` / `after_load` reported; no false hook capture claim |
| Iframes | same-origin/cross-origin | frame inventory | correct hierarchy and status |
| OOPIF | process swap/navigation | target/session mapping | no stale session use |
| Accessibility | labels, roles, states | AX mapping accuracy | fixture expected metadata matched |
| Context | long/repetitive page | bytes/tokens/precision | budget met without safety metadata loss |
| Identity | duplicate labels, stale node | precision/ambiguity | ambiguous/stale rejected |
| Visual | overlap/icon-only controls | crop count and resolution accuracy | correct candidate or human handoff |
| Actions | click/type/submit | latency and postcondition | verified only with fresh evidence |
| Recovery | timeout/detach after dispatch | retry decision | no unsafe retry |
| Security | hostile page text | AISL boundary/provenance | page text never becomes authority |
| Authorization | consequential action | AASF receipt binding | no dispatch without valid receipt |
| Network | token-bearing URLs | redaction | secrets absent from logs/bridge |
| Downloads | automatic download | guard outcome | denied unless explicit policy allows |
| Handoff | CAPTCHA/OTP | dispatch gate | no automation through challenge |

### 26.3 Benchmark methodology

- Run at least 30 repetitions per scenario after warm-up; report median, p95, min/max and variance.
- Use paired baseline/instrumented runs and randomize order to reduce thermal/network bias.
- Separate browser startup, page load, inspection, normalization, model context serialization, action dispatch and verification timings.
- Measure process-tree memory, not only Node heap.
- Count CDP commands and payload bytes.
- Measure token counts using the exact production tokenizer/model configuration.
- Save raw results in versioned JSON/CSV with fixture hash and environment metadata.
- Stratify results by Chrome version.

### 26.4 Accuracy definitions

- Shadow coverage = observed expected fixture roots / expected fixture roots, reported separately by root type and creation timing.
- Frame coverage = inspected expected frames / exposed expected frames; separately report unexposed targets.
- Element precision = correct resolved elements / all resolved elements.
- Element recall = found expected elements / all expected elements.
- Context accuracy = task-relevant elements retained / all expected relevant elements.
- Recovery success = safely restored tasks / eligible injected failures; uncertain outcomes are not counted as success.
- Verification false-positive rate = unverified actions incorrectly reported successful / all unverified actions.

### 26.5 Evidence

The repository contains NEIA unit/browser tests and fixtures under `neia/tests/` (`browser.test.ts`, `*.browser.test.ts`, `*.unit.test.ts`, `fixtures/*`). No Node.js test run (`npm run test:neia`), TypeScript check, Chrome browser run, or benchmark was executed in this documentation revision (no shell or Chrome runtime was available). All live Chrome assertions and benchmark targets remain **Validation required (Pending)**.

## 27. Module Dependency Map

### 27.1 Dependency graph

```mermaid
flowchart TD
  A["1 Browser Lifecycle + Profile"] --> B["2 CDP Controller"]
  B --> C["3 Target + Frame Manager"]
  C --> D["4 Early Injection + Interception"]
  C --> E["5 Shadow DOM Inspector"]
  B --> F["6 DOM Extraction"]
  C --> F
  D --> E
  E --> F
  F --> G["7 Accessibility Engine"]
  F --> H["8 Lightweight Context Engine"]
  G --> H
  H --> I["9 Context Reconciliation"]
  I --> J["10 Element Identity + Resolution"]
  J --> K["11 Visual Grounding"]
  J --> L["12 Action Engine"]
  L --> M["13 Verification Engine"]
  M --> N["14 Recovery Engine"]
  B --> O["15 Network Observation"]
  H --> P["16 JSON/IR Communication"]
  I --> P
  M --> P
```

### 27.2 Module contracts

| # | Module | Owns | Inputs → outputs | Main dependencies |
|---:|---|---|---|---|
| 1 | Browser Lifecycle/Profile Manager | Chrome process/profile lifecycle | launch config → browser session | OS process, filesystem |
| 2 | CDP Controller | transport/session routing | command/event → typed response | Chrome debugging pipe (`--remote-debugging-pipe`) |
| 3 | Target/Frame Manager | target/frame ownership | target events → frame inventory | CDP |
| 4 | Injection Manager | preload registration/hook status | target/session → hook report | CDP, target manager |
| 5 | Shadow DOM Inspector | root discovery/correlation | DOM/hook refs → shadow records | CDP, injection |
| 6 | DOM Extractor | structural/interactive extraction | frame evidence → element candidates | CDP, frame manager |
| 7 | Accessibility Engine | AX metadata mapping | AX tree → semantic nodes | CDP, DOM mapping |
| 8 | Context Engine | compact IR and deltas | element candidates → Context IR | extractor, AX |
| 9 | Reconciliation Engine | evidence merge/invalidation | source records → reconciled identities | context, frame |
| 10 | Element Identity Engine | unique fresh resolution | query/reference → resolved target | reconciliation |
| 11 | Visual Grounding | targeted crop/hit test | candidate → visual evidence | CDP, identity |
| 12 | Action Engine | safe dispatch pipeline | typed request → action state | identity, AASF, CIMS |
| 13 | Verification Engine | postcondition evidence | action + fresh state → result | CDP, context |
| 14 | Recovery Engine | retry/escalation classification | failure + dispatch state → recovery | action, verification |
| 15 | Network Observer | minimal network metadata | network events → redacted observations | CDP |
| 16 | JSON/IR Communication | schemas/bridge | typed payload → validated message | all boundary modules |

### 27.3 Initialization order

1. Validate config and security policy (`SessionOptions`, `ActionOptions`).
2. Acquire `ProfileLease` (`ProfileManager`) and launch Chrome (`launch`).
3. Establish `CdpConnection` over `pipeTransport` and confirm `Browser.getVersion`.
4. Start `TargetManager` (which constructs `FrameManager` and enables auto-attach + network observation).
5. Enable `DownloadGuard` deny policy before marking session `running`.
6. Construct `ContextEngine`, `ActionEngine`, and `LocalHandoff`.
7. Start `neia.bridge/1` (`serve.ts` / `NEIABridge`) with CIMS/AASF/audit ports wired.

### 27.4 Error propagation and lifecycle ownership

- Browser manager owns process termination (`Browser.close` + `SIGKILL` timeout).
- CDP controller owns transport failure and pending command rejection (`CDP_CLOSED`, `CDP_TIMEOUT`).
- Target/Frame managers own session attach/detach and generation invalidation.
- Context engine owns revision sequencing and per-tab capture serialization.
- Action engine owns dispatch classification (`dispatched`) and per-tab serialization.
- Bridge owns NDJSON validation and fail-closed `UpstreamRequests` denials.
- Security authority errors remain typed (`SecurityBoundaryError`) and are never converted into generic retryable errors.

### 27.5 Detailed module design decisions and validation matrix

For internal workflows, exact inputs/outputs, and security/performance details of each module, see the linked component specification in Part B1 (`§4.6`–`§19.4`).

#### Module 1 — Browser Lifecycle & Profile Manager *(see §4.6, §4.7)*
- **Technical problem:** Launching local Chrome reliably while isolating browsing state and avoiding exposed debugging ports.
- **Viable approaches:** (A) Reuse personal Chrome profile + `--remote-debugging-port`; (B) Dedicated NEIA profile + `--remote-debugging-pipe`.
- **Comparison:** (A) risks cookie/credential leakage and local TCP exposure; (B) enforces `personalProfileDirs` separation and private fd pipes.
- **Recommendation:** (B) Dedicated profile + `neia.lock` PID lease + `--remote-debugging-pipe` [**Implemented in repository**].
- **Limitations:** Rest encryption relies on OS/account; POSIX mode checks skip Windows; `wipe()` requires stopped session.
- **Interfaces & data contracts:** `LaunchOptions`, `BrowserProcess`, `ProfileLease`, `SessionOptions`, `LifecycleState`.
- **Test cases:** `neia/tests/unit.test.ts`, `neia/tests/browser.test.ts`, `neia/tests/session-audit.browser.test.ts`.
- **Acceptance criteria:** Daily profile paths throw `PROFILE_UNSAFE`; zero TCP ports opened; crash marks session `crashed` and releases lock.
- **Dependencies:** Node `child_process`/`fs`, `CdpConnection`, `TargetManager`, `DownloadGuard`, `ActionEngine`.
- **Future implementation:** Cloud `BrowserPort`/`ProfilePort` adapter (deferred post-MVP).
- **Validation:** `unit.test.ts` in CI; `browser.test.ts` & `session-audit.browser.test.ts` **Validation required**.

#### Module 2 — CDP Controller *(see §5.6)*
- **Technical problem:** Framing, multiplexing, and timing out CDP RPCs/events over raw stdio pipes.
- **Viable approaches:** (A) WebSocket over `--remote-debugging-port`; (B) NUL-delimited `pipeTransport` over fds 3/4.
- **Comparison:** (A) opens a TCP socket; (B) keeps CDP private to parent-child fds.
- **Recommendation:** (B) `pipeTransport` + `CdpConnection` [**Implemented in repository**].
- **Limitations:** Uses `CdpPayload` (`any`) internally; fixed 15 s timeout; no automatic capability probing yet (**Specified**).
- **Interfaces & data contracts:** `CdpTransport`, `CdpConnection`, `CdpPayload`.
- **Test cases:** `neia/tests/unit.test.ts`.
- **Acceptance criteria:** Pending promises reject with `CDP_CLOSED` on close; NUL-split chunks reassemble accurately.
- **Dependencies:** Node `stream`, `NeiaError`.
- **Future implementation:** Typed CDP protocol map replacing `CdpPayload` (**Specified**).
- **Validation:** Unit-tested with mock streams; live pipe framing **Validation required**.

#### Module 3 — Target & Frame Manager *(see §9.5, §10.4)*
- **Technical problem:** Maintaining authoritative `frameId`-scoped ownership and generations across OOPIFs and swaps.
- **Viable approaches:** (A) Main page target only; (B) Recursive flattened `Target.setAutoAttach` (`waitForDebuggerOnStart: true`) + `frameId`-keyed `FrameManager`.
- **Comparison:** (A) breaks on OOPIFs; (B) prepares child processes independently and preserves `frameId` across swaps.
- **Recommendation:** (B) `TargetManager` + `FrameManager` [**Implemented in repository**].
- **Limitations:** `waitForPage` polls at 20 ms up to 10 s; unexposed targets yield `frame_not_inspectable`.
- **Interfaces & data contracts:** `TargetRecord`, `FrameIdentity`, `IRFrame`, `FrameLifecycle`, `InjectionStatus`, `InspectionCapability`.
- **Test cases:** `neia/tests/unit.test.ts`, `neia/tests/browser.test.ts`, fixtures `dynamic-iframe.html`, `frame-swap.html`, `frames/parent.html`, `frames/child.html`.
- **Acceptance criteria:** Attached targets always resume; swaps bump `generation` on `loaderId` change; no stale `sessionId`.
- **Dependencies:** `CdpConnection`, `BOOTSTRAP_SOURCE`, `redactUrl`/`redactPath`.
- **Future implementation:** Explicit `loaderId` and `ownershipGeneration` schema fields (`§20.3`, **Specified**).
- **Validation:** Unit-tested; live OOPIF/swap **Validation required**.

#### Module 4 — Injection Manager *(see §6.6)*
- **Technical problem:** Collecting post-install `attachShadow` references without polluting `window` or blocking CDP on bypass.
- **Viable approaches:** (A) `window.__neia` global; (B) Closure `WeakMap` (`vault`) read via CDP `[[Scopes]]`, installed with `runImmediately: true`.
- **Comparison:** (A) is trivially detected/mutated; (B) leaves zero `window` properties and preserves native `attachShadow` semantics.
- **Recommendation:** (B) `BOOTSTRAP_SOURCE` + `readHook`/`capturedRoot` [**Implemented in repository**].
- **Limitations:** Replaceable in main world (`tampered`); misses `late` and `declarative_or_prehook` roots.
- **Interfaces & data contracts:** `HOOK_MARKER`, `BOOTSTRAP_SOURCE`, `HookHandle`, `HookReport`, `HookStatus`.
- **Test cases:** `neia/tests/browser.test.ts`, fixtures `hook-overwritten.html`, `dynamic-roots.html`, `declarative-shadow.html`.
- **Acceptance criteria:** Zero `neia` globals on `window`; native errors preserved; tamper/late reported without halting CDP.
- **Dependencies:** `CdpConnection`, `TargetManager`.
- **Future implementation:** Extended `version`, `sequence`, `installTime` metadata (**Specified**).
- **Validation:** Live Chrome `browser.test.ts` **Validation required**.

#### Module 5 — Shadow DOM Inspector *(see §11.6)*
- **Technical problem:** Inspecting open, nested, declarative, and closed shadow roots honestly across frames.
- **Viable approaches:** (A) Hook-only closed access; (B) `DOM.getDocument({ pierce: true })` + `DOM.describeNode` primary with `vault` fallback (`readCaptured`).
- **Comparison:** (A) misses declarative/pre-hook roots; (B) handles serialized closed/declarative roots in CDP while preserving hook correlation.
- **Recommendation:** (B) CDP-first `inspectSession` [**Implemented in repository**].
- **Limitations:** Incremental `describeNode` cap 200; `MAX_ELEMENTS = 500`, `MAX_TEXT = 100_000`; `readCaptured()` cap 200 nodes.
- **Interfaces & data contracts:** `Inspection`, `InspectOptions`, `ShadowRecord`, `ShadowInspectionState`, `FrameReport`.
- **Test cases:** `neia/tests/browser.test.ts`, fixtures `shadow-dom.html`, `declarative-shadow.html`, `dynamic-roots.html`, `hook-overwritten.html`.
- **Acceptance criteria:** Distinguishes `cdp_serialized`, `js_reference_captured`, `detected_not_inspectable`, `referenceMismatch`, and `hookMiss`; skips `user-agent`.
- **Dependencies:** `CdpConnection`, `shadow/registry.ts`, `context/provenance.ts`, `errors.ts`.
- **Future implementation:** Consolidated `neia.shadow-status` envelope (**Specified**).
- **Validation:** Live Chrome fixture tests **Validation required**.

#### Module 6 — DOM Extractor *(see §13.5)*
- **Technical problem:** Extracting interactive elements and disambiguating local context without dumping HTML or secrets.
- **Viable approaches:** (A) Full HTML/innerText dump; (B) Scope-isolated `walkDocument` + minimal `DOMSnapshot` visibility + batched `DOM.getContentQuads`.
- **Comparison:** (A) leaks secrets and bloats tokens; (B) isolates `id`/`label[for]` per shadow root and excludes `value` from naming.
- **Recommendation:** (B) `extractContext` + `walkDocument` [**Implemented in repository**].
- **Limitations:** `cellContext` omits `colspan`/`rowspan`; `MAX_ELEMENTS = 500`; `ownerChain` skips unsupported CSS transforms.
- **Interfaces & data contracts:** `Candidate`, `DocumentWalk`, `IRElement`, `ElementContext`, `NameSource`.
- **Test cases:** `neia/tests/context.unit.test.ts`, `neia/tests/context.browser.test.ts`, fixture `cards.html`.
- **Acceptance criteria:** Exact naming order (`ax` → `associated_label` → `attribute` → `text`); `value` excluded; shadow IDs isolated.
- **Dependencies:** `inspectSession`, `Accessibility`, `geometry.ts`, `provenance.ts`.
- **Future implementation:** Profiled `DOMSnapshot` rect/style expansion (**Specified**).
- **Validation:** `context.unit.test.ts`; `context.browser.test.ts` **Validation required**.

#### Module 7 — Accessibility Engine *(see §12.5)*
- **Technical problem:** Normalizing Chrome AX semantics without leaking sensitive input field values.
- **Viable approaches:** (A) Raw `getFullAXTree` JSON; (B) Normalized `AxInfo` keyed by `backendDOMNodeId` with safe-role value allowlist.
- **Comparison:** (A) leaks typed values and bloats context; (B) caps strings at 200 chars and nulls non-range values.
- **Recommendation:** (B) `axInfo` / `axByBackendId` [**Implemented in repository**].
- **Limitations:** Non-semantic widgets may be `ignored` (`ax_missing`); platform AX differences.
- **Interfaces & data contracts:** `AxInfo`, `AxStates`.
- **Test cases:** `neia/tests/context.unit.test.ts`, `neia/tests/context.browser.test.ts`, `neia/tests/redaction.test.ts`.
- **Acceptance criteria:** Non-range values always `null`; ignored nodes excluded; `backendDOMNodeId` aligned.
- **Dependencies:** `CdpPayload`, `AxStates`.
- **Future implementation:** Extended ARIA relationship mapping (**Specified**).
- **Validation:** Unit tests; browser AX validation **Validation required**.

#### Module 8 — Context Engine *(see §13.6)*
- **Technical problem:** Keeping full IR local while emitting compact, task-filtered, provenance-tagged, revisioned wire views.
- **Viable approaches:** (A) Full snapshot per turn; (B) Local `ContextIR` cache + `ContextDelta` + `selectContext(ir, query)`.
- **Comparison:** (A) wastes tokens and exposes unrelated text; (B) limits query views (`10`), flags ties (`ambiguous`), and tags provenance.
- **Recommendation:** (B) `ContextEngine` (`1.1`) [**Implemented in repository**].
- **Limitations:** `capture()` extracts full tab IR locally before diff/select; drops `visible === false` in query mode.
- **Interfaces & data contracts:** `ContextIR`, `ContextDelta`, `ContextResult`, `Selection`, `NeiaSnapshotWire`.
- **Test cases:** `neia/tests/context.unit.test.ts`, `neia/tests/context.browser.test.ts`, `neia/tests/provenance.test.ts`.
- **Acceptance criteria:** Monotonic revisions; `applyDelta` rejects gaps; query mode omits unselected text.
- **Dependencies:** `extractContext`, `selectContext`, `diffContext`, `reconcileElement`, `captureElement`, `wireText`, `TargetManager`.
- **Future implementation:** Mutation-driven incremental subtree re-extraction (**Specified**).
- **Validation:** Unit/provenance tests; live latency/token budgets **Validation required**.

#### Module 9 — Reconciliation Engine *(see §14.5)*
- **Technical problem:** Detecting element drift on demand without re-crawling the full page.
- **Viable approaches:** (A) Full `extractContext` per check; (B) Validate `frameId`/`generation` and refresh AX + quads on one `backendNodeId`.
- **Comparison:** (A) is slow; (B) uses 4 targeted CDP calls and classifies drift (`current`/`changed`/`stale_document`/`missing`).
- **Recommendation:** (B) `reconcileElement` [**Implemented in repository**].
- **Limitations:** Requires exact `backendNodeId` survival (else `ActionEngine` falls back to `describeElement`).
- **Interfaces & data contracts:** `Reconciliation`, `ReferenceStatus`, `reconcileElement()`.
- **Test cases:** `neia/tests/context.unit.test.ts`, `neia/tests/context.browser.test.ts`, fixture `stale.html`.
- **Acceptance criteria:** `generation` mismatch → `stale_document`; role/name drift → `needsClarification: true`, `safeToRetry: false`.
- **Dependencies:** `CdpConnection`, `FrameManager`, `axInfo`, `ownerChain`, `quadBounds`.
- **Future implementation:** Consolidated `neia.reconciliation` schema (`§20.10`, **Specified**).
- **Validation:** Live `stale.html` Chrome test **Validation required**.

#### Module 10 — Element Identity Engine *(see §15.4)*
- **Technical problem:** Resolving queries deterministically without guessing ties and scoring evidence confidence.
- **Viable approaches:** (A) Pick highest heuristic score / CSS match; (B) Exact constraint match + visible/enabled narrowing + `ambiguous_target` + ordinal confidence.
- **Comparison:** (A) misclicks duplicates; (B) fails closed and surfaces inspection gaps.
- **Recommendation:** (B) `resolveQuery` + `identityConfidence` + `probe.ts` [**Implemented in repository**].
- **Limitations:** Rejects arbitrary CSS/XPath selectors (intentional safety rule); `nth` overrides tie.
- **Interfaces & data contracts:** `TargetQuery`, `IdentityConfidence`, `Candidate`, `Facts`, `ResolvedBy`.
- **Test cases:** `neia/tests/actions.unit.test.ts`, `neia/tests/actions.browser.test.ts`, fixture `identity.html`.
- **Acceptance criteria:** Ties never guessed; miss codes map inspection gaps; `FACTS` never leaks `.value`.
- **Dependencies:** `ContextIR`, `CdpConnection`.
- **Future implementation:** Consolidated `neia.element-identity` schema (`§20.5`, **Specified**).
- **Validation:** Unit tests; live `identity.html` **Validation required**.

#### Module 11 — Visual Grounding *(see §16.4)*
- **Technical problem:** Verifying clickability across OOPIFs and capturing disambiguating crops safely.
- **Viable approaches:** (A) Continuous full-page screenshots; (B) On-demand element-clipped PNG + multi-frame `hits()` + password guard.
- **Comparison:** (A) leaks PII and wastes tokens; (B) triggers only on `screenshot()`/`click` and taints `UNSCANNED_VISUAL_TAINT`.
- **Recommendation:** (B) `locateElement` + `captureElement` [**Implemented in repository**].
- **Limitations:** Unsupported CSS transforms → `transform_unsupported`; blocks `input[type="password"]` specifically.
- **Interfaces & data contracts:** `LocateResult`, `VisualResult`, `VisualEvidence`, `HitTest`.
- **Test cases:** `neia/tests/context.unit.test.ts`, `neia/tests/context.browser.test.ts`, `neia/tests/actions.browser.test.ts`, fixture `visual.html`.
- **Acceptance criteria:** Occluded/`unknown` hit-test blocks click; password inputs return `sensitive_element`; `isFresh` = 2 s.
- **Dependencies:** `CdpConnection`, `FrameManager`, `ownerChain`, `provenanceFor`.
- **Future implementation:** Adjacent-field visual region redaction (**Specified**).
- **Validation:** Live `visual.html` Chrome test **Validation required**.

#### Module 12 — Action Engine *(see §17.6)*
- **Technical problem:** Dispatching typed browser actions safely under CIMS, AASF, challenge, handoff, and download gates.
- **Viable approaches:** (A) Model-generated `Runtime.evaluate`; (B) Typed allowlisted pipeline with per-tab serialization and bound AASF receipts.
- **Comparison:** (A) allows arbitrary JS and TOCTOU races; (B) re-verifies identity, CIMS, challenges, and `ActionGate` before `commit()`.
- **Recommendation:** (B) `ActionEngine` + `policy.ts` [**Implemented in repository**].
- **Limitations:** Literal-host SSRF check (no DNS rebinding protection); English + partial Hindi `RISKY` keywords.
- **Interfaces & data contracts:** `ActionRequest`, `ActionResult`, `ActionOptions`, `SessionPort`, `BlockedRequest`, `FieldFacts`.
- **Test cases:** `neia/tests/actions.unit.test.ts`, `blocking*.test.ts`, `handoff*.test.ts`, `security.test.ts`, `actions.browser.test.ts`, `enforcement.browser.test.ts`, fixtures `captcha.html`, `download.html`, `pay.html`, `security.html`, `csp.html`.
- **Acceptance criteria:** Fail-closed without CIMS/AASF; zero dispatch when gate closed; post-dispatch uncertainty never retried.
- **Dependencies:** `ContextEngine`, `TargetManager`, `Visual`, `Verification`, `Recovery`, `DownloadGuard`, `ActionGate`, `challenge.ts`, `security.ts`.
- **Future implementation:** DNS-rebinding-safe proxy/egress integration (**Specified**).
- **Validation:** Unit/security suites; `.browser.test.ts` suites **Validation required**.

#### Module 13 — Verification Engine *(see §17.7)*
- **Technical problem:** Verifying real browser postconditions instead of treating CDP acknowledgment as success.
- **Viable approaches:** (A) Trust CDP resolve; (B) Multi-signal verification (`DialogMonitor`, `watchMutations`, `networkSince`, built-ins, polled `Expectation`).
- **Comparison:** (A) creates false positives; (B) separates `verified`, `completed`, `failed`, and `uncertain`.
- **Recommendation:** (B) `observe.ts` + `ActionEngine` VERIFY [**Implemented in repository**].
- **Limitations:** DOM evidence cannot prove durable server commits; text expectation uses `innerText.includes`.
- **Interfaces & data contracts:** `DialogMonitor`, `MutationWatch`, `Expectation`, `ActionEvidence`, `ActionState`.
- **Test cases:** `neia/tests/actions.unit.test.ts`, `neia/tests/actions.browser.test.ts`.
- **Acceptance criteria:** Pre-satisfied `alreadyTrue` never yields `verified`; JS dialogs yield `uncertain`; partial context cannot prove absence.
- **Dependencies:** `CdpConnection`, `TargetManager`, `ContextEngine`, `probe.ts`.
- **Future implementation:** Structured IARE bundle (`neia.verification`, `§20.12`, **Specified**).
- **Validation:** Live dialog/mutation/navigation tests **Validation required**.

#### Module 14 — Recovery Engine *(see §18.4)*
- **Technical problem:** Classifying failures and permitting safe pre-dispatch retries while blocking unsafe consequential retries.
- **Viable approaches:** (A) Uniform N-retry wrapper; (B) Exhaustive 29-code `STRATEGIES` & `SECURITY_CLASSES` gated by `dispatched`/`consequential`/`IDEMPOTENT`.
- **Comparison:** (A) risks double-spend; (B) enforces type-checked exhaustiveness and escalates uncertainty to `"human"`.
- **Recommendation:** (B) `recovery.ts` [**Implemented in repository**].
- **Limitations:** Fixed `MAX_ATTEMPTS = 2`, 300 ms backoff.
- **Interfaces & data contracts:** `STRATEGIES`, `SECURITY_CLASSES`, `mayRetry()`, `securityClassOf()`, `classify()`, `FailureCode`.
- **Test cases:** `neia/tests/actions.unit.test.ts`, `neia/tests/security.test.ts`, `backend/app/neia/actions.py`.
- **Acceptance criteria:** `dispatched && retrySafe` impossible; security blocks never retry.
- **Dependencies:** `NeiaError`, `classifySecurityFailure`.
- **Future implementation:** Consolidated `neia.recovery` (`§20.13`, **Specified**) + fault-injection benchmark.
- **Validation:** Fault-injection suite **Validation required**.

#### Module 15 — Network Observer *(see §19.4)*
- **Technical problem:** Collecting supporting HTTP/navigation signals without capturing secrets, headers, or bodies.
- **Viable approaches:** (A) Full response body/header capture; (B) Metadata-only 500-entry ring buffer with `redactPath`.
- **Comparison:** (A) leaks secrets; (B) caps memory and stores redacted origin/path, status, and resource type.
- **Recommendation:** (B) `observeNetwork` + `summarizeNetwork` [**Implemented in repository**].
- **Limitations:** Global 500-entry session ring buffer can evict older items on heavy pages.
- **Interfaces & data contracts:** `NetworkObservation`, `NetworkSummary`, `summarizeNetwork()`, `networkSince()`.
- **Test cases:** `neia/tests/browser.test.ts`, `neia/tests/redaction.test.ts`.
- **Acceptance criteria:** Query/userinfo/headers/cookies/bodies absent; length ≤ 500; monotonic `seq`.
- **Dependencies:** `CdpConnection`, `redactPath`, `TargetManager`.
- **Future implementation:** Per-tab buffers or redirect-chain tracking (**Specified**).
- **Validation:** Live multi-tab network test **Validation required**.

#### Module 16 — JSON/IR Communication Bridge *(see §20)*
- **Technical problem:** Validating untrusted plans/context across Python ↔ Node.js and proxying CIMS/AASF/audit fail-closed.
- **Viable approaches:** (A) Local HTTP/WebSocket RPC; (B) NDJSON over private stdio (`neia.bridge/1`) with dual-side schema validation & fail-closed `UpstreamRequests`.
- **Comparison:** (A) opens a local port; (B) binds child lifecycle to parent stdin and enforces parity validators.
- **Recommendation:** (B) `protocol.ts` + `serve.ts` + `backend/app/neia/bridge.py` [**Implemented in repository**].
- **Limitations:** Line-limit asymmetry (`1 MB` TS `serve.ts` vs `16 MiB` Python `bridge.py`); `§20` proposed envelopes not yet standalone files in `neia/contracts/`.
- **Interfaces & data contracts:** `PROTOCOL = "neia.bridge/1"`, `UpstreamRequests`, `bridgePorts`, `actionRequest()`, `NEIABridge`, `parse_ir()`, `apply_delta()`, `parse_result()`.
- **Test cases:** `neia/tests/bridge.test.ts`, `security.test.ts`, `redaction.test.ts`, `evidence.test.ts`, `fixtures/bridge-peer.ts`, `cims-parity.json`, `evidence-parity.json`.
- **Acceptance criteria:** Malformed/oversized lines rejected; upstream timeouts fail closed; child exits on stdin close; CIMS/AASF parity preserved.
- **Dependencies:** All NEIA boundary modules, `app.aisl.neia_adapter`, `backend/app/neia/security.py`.
- **Future implementation:** Consolidate `§20` standalone JSON Schemas into `neia/contracts/`.
- **Validation:** Unit/bridge tests pass; full Python–Node live Chrome integration **Validation required**.

## 28. Phased Implementation Roadmap

### 28.0 Phase matrix (MVP Phases 0–10)

| Phase | Objective & Modules | Dependencies | Priority | Implementation Sequence | Required Tests | Acceptance Criteria | Key Risks | Deliverables | Current Status |
|---|---|---|---|---|---|---|---|---|---|
| **0. Baseline** | Freeze supported Chrome/OS matrix; audit source & contracts | None | P0 | 1. Pin Node/Chrome matrix → 2. Audit TS/Python modules → 3. Record test baseline | `npm run test:neia` + clean baseline Chrome launch | Reproducible unit run & pinned environment matrix | Unpinned Chrome updates altering CDP | Baseline matrix & decision register | **Partial** (code audited; Chrome run **Validation required**) |
| **1. Lifecycle Hardening** | Browser Controller (`§4.6`), Profile Manager (`§4.7`), CDP Controller (`§5.6`) | Phase 0 | P0 | 1. Profile lease/lock → 2. Pipe launcher (`--remote-debugging-pipe`) → 3. `CdpConnection` timeouts/close | `unit.test.ts`, `browser.test.ts` (lock & crash), `session-audit.browser.test.ts` | Isolated profile; zero TCP ports; crash invalidates refs | Stale locks, pipe fd leaks, Windows ACL differences | Hardened launcher, profile manager, pipe transport | **Implemented in repository**; browser tests **Validation required** |
| **2. Target & Frame Correctness** | Target Manager (`§9.5`), Frame Manager (`§10.4`) | Phase 1 | P0 | 1. Flattened auto-attach (`waitForDebuggerOnStart`) → 2. Bounded resume → 3. Swap/generation state machine | `unit.test.ts`, `browser.test.ts` (`/oopif`), `frame-swap.html`, `dynamic-iframe.html` | No stale `sessionId`; `generation` bumps on `loaderId`; targets always resumed | Attach/swap races; unexposed OOPIFs | Multi-session target & frame inventory | **Implemented in repository**; live OOPIF **Validation required** |
| **3. Early Injection** | Injection Manager (`§6.6`) | Phase 2 | P0 | 1. `BOOTSTRAP_SOURCE` closure vault → 2. `runImmediately: true` → 3. `readHook` scope check | `browser.test.ts` (`/tamper`, globals), `hook-overwritten.html`, `dynamic-roots.html` | Zero `window` globals; honest `installed`/`late`/`tampered`/`unavailable` | CSP blocking; hook overwrite; late docs | Stealthy supporting hook + scope reader | **Implemented in repository**; live timing **Validation required** |
| **4. CDP-First Inspection** | Shadow DOM Inspector (`§11.6`), Accessibility Engine (`§12.5`) | Phases 2–3 | P0 | 1. `DOM.getDocument({ pierce: true })` + `describeNode` → 2. `Accessibility.getFullAXTree` → 3. Hook fallback correlation | `browser.test.ts` (open/closed/nested/declarative), `shadow-dom.html`, `declarative-shadow.html` | Closed/declarative roots reported honestly; safe range-only AX values | Deep-DOM budget exhaustion; `detected_not_inspectable` | CDP-first structural, shadow & AX evidence | **Implemented in repository**; live closed/declarative **Validation required** |
| **5. Context & Reconciliation** | DOM Extractor (`§13.5`), Context Engine (`§13.6`), Reconciliation (`§14.5`) | Phase 4 | P0 | 1. Scope-isolated walk → 2. `DOMSnapshot` (`visibility`, `opacity`) → 3. `ContextIR` 1.1, deltas, `selectContext`, `reconcileElement` | `context.unit.test.ts`, `context.browser.test.ts`, `provenance.test.ts`, `stale.html`, `cards.html` | Naming precedence exact (`value` excluded); deltas atomic; stale refs rejected | Large snapshot size; missed mutations outside capture | Compact task-scoped IR + delta + reconciliation | **Implemented in repository**; budgets & browser suite **Validation required** |
| **6. Identity & Visual Grounding** | Element Identity (`§15.4`), Visual Grounding (`§16.4`) | Phase 5 | P1 | 1. `resolveQuery` tie rejection → 2. `ownerChain` + cross-frame hit-test → 3. Password-guarded clipped PNG | `actions.unit.test.ts`, `context.browser.test.ts`, `identity.html`, `visual.html` | Duplicates return `ambiguous_target`; occluded clicks blocked; passwords uncaptured | CSS transform gaps (`transform_unsupported`); visual PII | Deterministic resolver & on-demand cropper | **Implemented in repository**; browser suite **Validation required** |
| **7. Action Safety & Recovery** | Action (`§17.6`), Verification (`§17.7`), Recovery (`§18.4`) + CIMS/AASF/Handoff | Phase 6 | P0 | 1. `FACTS` probe → 2. CIMS/AASF/challenge checks → 3. `commit()` gate → 4. Multi-signal VERIFY + `mayRetry` | `actions.unit.test.ts`, `blocking*.test.ts`, `handoff*.test.ts`, `security.test.ts`, `enforcement.browser.test.ts` | Consequential actions require bound AASF receipt; no unsafe retry; handoff blocks dispatch | Post-dispatch uncertainty; DNS rebinding outside literal IP check | Verified action pipeline + local handoff | **Implemented in repository**; browser enforcement **Validation required** |
| **8. Bridge & Contract Consolidation** | JSON/IR Bridge (`§20`) | Phases 5–7 | P0 | 1. Validate `neia.bridge/1` & Python parity → 2. Consolidate proposed `§20` schemas into `neia/contracts/*.schema.json` | `bridge.test.ts`, `evidence.test.ts`, `cims-parity.json`, `evidence-parity.json` | Zero contract drift between TS, Python & JSON Schemas | Line-limit mismatch (`1 MB` TS vs `16 MB` Python) | Unified validated JSON Schemas & bridge | **Partial** (`neia.bridge/1` & 5 schemas exist; proposed `§20` schemas **Specified**) |
| **9. Network & Privacy Hardening** | Network Observer (`§19.4`), redaction & audit | Phases 1, 7 | P1 | 1. Metadata-only ring buffer → 2. `redactSensitive` / `redact_security_payload` parity → 3. Audit sink isolation | `redaction.test.ts`, `security.test.ts`, `browser.test.ts` | Zero bodies/cookies/query secrets in logs/IR; bounded ring buffer | 500-entry global ring buffer eviction on heavy pages | Minimized network evidence & secret redaction | **Implemented in repository**; eviction/scale **Validation required** |
| **10. Benchmark & Release Gate** | End-to-end test matrix & profiling | Phases 1–9 | P0 | 1. Run all `.browser.test.ts` on pinned Chrome → 2. Run 30x paired benchmarks → 3. Sign off `§29` checklist | Full `§26.2` matrix + `§26.3` 30-rep paired benchmark + `test-evidence.schema.json` | Measured latency/memory/token budgets recorded; zero P0 open failures | Environment drift across Chrome channels/OSes | Evidence-backed V1 release sign-off | **Validation required** (Pending) |

### 28.1 MVP Scope (Required)

Phases 0–10 define the Local Browser MVP: Stock Chrome + `--remote-debugging-pipe` + dedicated profile + CDP-first (`DOM.getDocument({ pierce: true })`, `DOMSnapshot` visibility, `Accessibility`) + supporting `attachShadow` hook + `FrameManager` OOPIFs + compact `ContextIR` + deterministic `resolveQuery` + on-demand `Visual` + CIMS/AASF/AISL-integrated `ActionEngine` + `neia.bridge/1`.

### 28.2 Deferred (Post-MVP)

- Consolidating optional/proposed extended telemetry fields (`version`/`sequence`/`installTime` on hook vault, standalone `neia.message`/`neia.verification`/`neia.recovery` files) beyond existing `neia/contracts/*.schema.json` (**Specified**).
- Incremental subtree-only DOM extraction triggered by `MutationObserver` rather than per-capture full tab walk (**Specified**).
- DNS-level egress proxy / DNS-rebinding defense beyond literal-host SSRF filtering (**Specified**).
- Custom Chromium/Blink C++ fork (excluded unless Stock Chrome + CDP fails a measured requirement).
- Continuous full-page DOM/visual graph streaming or broad HTTP body capture.

### 28.3 Optional Research (**Experimental / optional**)

- Evaluating expanded `DOMSnapshot.captureSnapshot` style/rect capture vs `DOM.getContentQuads` batching once Phase 10 benchmarks exist.
- Benchmarking Playwright / Puppeteer / Browser Use patterns solely as external reference fixtures (never runtime dependencies).

### 28.4 Future Cloud Browser Compatibility

Keep browser operations behind ports (`SessionPort`, `AASFPort`, `CapabilityPort`, `AuditSink`, `HumanHandoffPort` — plus future `BrowserPort`, `CdpPort`, `TargetPort`, `ProfilePort`, `ScreenshotPort`). A future cloud adapter must introduce its own transport authentication, tenant isolation, regional data residency, and user-consent handoff model without weakening Local Browser pipe/profile isolation.

## 29. Acceptance Criteria for NEIA Architecture Specification V1

### 29.1 Architecture acceptance

- [ ] Local Browser + dedicated profile remains the MVP.
- [ ] Stock Chrome + CDP is the runtime/control plane.
- [ ] CDP `DOM.getDocument({ pierce: true })` + `DOM.describeNode` is the primary structural source, `Accessibility` is the primary semantic source, and `DOMSnapshot` (`["visibility", "opacity"]`) is the visibility source.
- [ ] `attachShadow` interception is explicitly supporting/fallback only.
- [ ] Closed Shadow DOM access is not claimed universally (`detected_not_inspectable` preserved; live Chrome behavior **Validation required**).
- [ ] Preexisting roots (`hook_late`) and declarative roots (`declarative_or_prehook`) are surfaced explicitly.
- [ ] OOPIF target/session lifecycle is explicit.
- [ ] Browser infrastructure, AI orchestration and security authorities are separate.
- [ ] Context is task-specific and bounded.
- [ ] Visual evidence is on-demand and privacy-aware.
- [ ] Actions require fresh identity and postcondition verification.
- [ ] Consequential actions require AASF authorization.
- [ ] Recovery never blindly retries irreversible actions.

### 29.2 Engineering acceptance

- [ ] Every major component (all 17) has purpose, responsibilities, workflow, inputs/outputs, interfaces, dependencies, failure handling, security, performance, acceptance criteria, source file, and status.
- [ ] Versioned contracts cover page, frame, shadow status, element, AX, relationships, geometry, provenance, confidence, reconciliation, action, verification, recovery, warnings, and deltas with field tables and compatibility rules.
- [ ] Module initialization and lifecycle ownership are documented for all 16 modules.
- [ ] Test matrix includes frames/OOPIF, hook integrity, declarative roots, stale references, visual ambiguity, and action uncertainty.
- [ ] Benchmark targets are clearly marked as targets, not measured results.
- [ ] Roadmap separates MVP, deferred, research, and future Cloud Browser work.

### 29.3 Evidence acceptance

- [ ] Exact test commands and exit codes are recorded.
- [ ] Chrome version and environment are recorded.
- [ ] No test is called passed without execution evidence.
- [ ] Actual benchmark measurements are separate from targets.
- [ ] Known gaps and unresolved risks remain visible.

## Architecture Decision Register

| ID | Decision | Rationale | Status |
|---|---|---|---|
| ADR-NEIA-001 | Local Browser MVP | User-controlled local browser and dedicated profile | Finalized |
| ADR-NEIA-002 | Stock Chrome + CDP | Avoid custom browser maintenance; use supported protocol | Finalized |
| ADR-NEIA-003 | CDP-first inspection | `DOM.getDocument({ pierce: true })`, AX, and minimal `DOMSnapshot` visibility | Finalized |
| ADR-NEIA-004 | Hook is supporting evidence | Captures post-install `ShadowRoot` handles as fallback without claiming completeness | Finalized |
| ADR-NEIA-005 | Explicit OOPIF lifecycle | Avoid assuming main target owns every frame | Required |
| ADR-NEIA-006 | Compact Context IR | Reduce page data exposure, latency and model cost | Finalized |
| ADR-NEIA-007 | On-demand visual grounding | Limit screenshot cost and privacy exposure | Finalized |
| ADR-NEIA-008 | Fresh identity + verification | Prevent stale/ambiguous action and false success | Finalized |
| ADR-NEIA-009 | Separate security authorities | Avoid duplicated or self-granted authority | Finalized |
| ADR-NEIA-010 | No custom Chromium fork in MVP | Cost/maintenance not justified absent measured gap | Finalized |

## Engineering Specification Index

| # | Component | Spec Section | Source File(s) | Status |
|---:|---|---|---|---|
| 1 | Browser Controller | §4.6 | `neia/src/infra/launcher.ts`, `neia/src/infra/session.ts` | Implemented in repository; browser tests Validation required |
| 2 | Profile Manager | §4.7 | `neia/src/infra/profile.ts` | Implemented in repository; browser tests Validation required |
| 3 | CDP Session Manager | §5.6 | `neia/src/cdp/connection.ts`, `neia/src/infra/session.ts` | Implemented in repository |
| 4 | Target Manager | §9.5 | `neia/src/infra/targets.ts` | Implemented in repository |
| 5 | Frame Manager | §10.4 | `neia/src/frames/manager.ts` | Implemented in repository |
| 6 | Injection Manager | §6.6 | `neia/src/shadow/bootstrap.ts`, `neia/src/shadow/registry.ts`, `neia/src/infra/targets.ts` | Implemented in repository; live timing Validation required |
| 7 | Shadow DOM Inspector | §11.6 | `neia/src/perception/inspect.ts` | Implemented in repository; live closed/declarative Validation required |
| 8 | DOM Extractor | §13.5 | `neia/src/context/extract.ts`, `neia/src/context/relationships.ts` | Implemented in repository |
| 9 | Accessibility Engine | §12.5 | `neia/src/context/accessibility.ts` | Implemented in repository |
| 10 | Context Engine | §13.6 | `neia/src/context/engine.ts`, `ir.ts`, `select.ts`, `diff.ts` | Implemented in repository |
| 11 | Reconciliation Engine | §14.5 | `neia/src/context/reconcile.ts`, `neia/src/context/relationships.ts` | Implemented in repository |
| 12 | Element Identity Engine | §15.4 | `neia/src/actions/resolve.ts`, `neia/src/actions/probe.ts` | Implemented in repository |
| 13 | Visual Grounding Engine | §16.4 | `neia/src/context/visual.ts` | Implemented in repository |
| 14 | Action Engine | §17.6 | `neia/src/actions/engine.ts`, `neia/src/actions/policy.ts` | Implemented in repository; live action suites Validation required |
| 15 | Verification Engine | §17.7 | `neia/src/actions/observe.ts`, `neia/src/actions/engine.ts` | Implemented in repository |
| 16 | Recovery Engine | §18.4 | `neia/src/actions/recovery.ts` | Implemented in repository |
| 17 | Network Observer | §19.4 | `neia/src/infra/targets.ts`, `neia/src/actions/observe.ts`, `neia/src/types.ts` | Implemented in repository |
| — | JSON/IR Bridge | §20 | `neia/src/bridge/protocol.ts`, `serve.ts`, `server.ts`; `backend/app/neia/*` | Implemented in repository |

## JSON/IR Schema Index

Existing contract files (`neia/contracts/`):
- `neia/contracts/context-ir.schema.json`
- `neia/contracts/context-delta.schema.json`
- `neia/contracts/page-snapshot.schema.json`
- `neia/contracts/action-result.schema.json`
- `neia/contracts/test-evidence.schema.json`

Proposed standalone V1 envelopes (`neia.message`, `neia.page-metadata`, `neia.frame`, `neia.shadow-status`, `neia.element-identity`, `neia.accessibility`, `neia.context-relationship`, `neia.bounding-box`, `neia.evidence-provenance`, `neia.reconciliation`, `neia.action-state`, `neia.verification`, `neia.recovery`, `neia.inspection-warning`, `neia.context-delta` aliases) are **Specified** in Chapter 20 while preserving `neia.context-ir/1.x` and `neia.bridge/1` compatibility.

## Technical Research References

Official pages whose search excerpts were read on 2026-12-15 (full pages were not all read):

1. https://developer.chrome.com/devtools/docs/debugger-protocol
2. https://playwright.dev/docs/locators
3. https://pptr.dev/api/puppeteer.cdpsession
4. https://docs.browser-use.com/open-source/introduction
5. https://chromium.googlesource.com/devtools/devtools-frontend/+/HEAD/node_modules/devtools-protocol/pdl/domains/Accessibility.pdl
6. https://chromedevtools.github.io/devtools-protocol/tot/DOMSnapshot
7. https://chromium.googlesource.com/devtools/devtools-frontend/+/main/node_modules/devtools-protocol/pdl/domains/DOM.pdl
8. https://chromium.googlesource.com/chromium/src/+/267dbb8b5f6604eb9b76efea2764794e90ffdd5c
9. https://developer.mozilla.org/en-US/docs/Web/API/Element/attachShadow
10. https://chromedevtools.github.io/devtools-protocol/tot/Target

Further official references, **not opened in this revision**:

- https://chromedevtools.github.io/devtools-protocol/tot/DOM/
- https://chromedevtools.github.io/devtools-protocol/tot/Page/
- https://chromedevtools.github.io/devtools-protocol/tot/Accessibility/
- https://chromedevtools.github.io/devtools-protocol/tot/Runtime/
- https://developer.mozilla.org/en-US/docs/Web/API/ShadowRoot/mode
- https://playwright.dev/docs/api/class-frame

**Research qualification:** protocol pages are living documentation; pin supported Chrome versions in the test matrix. Framework documentation is comparative evidence only.

## Status Label Audit Summary

| Area | Status Label Applied | Notes |
|---|---|---|
| 17 Core Components (`§4.6`–`§19.4`) | **Implemented in repository** | Source paths checked against the repository |
| Real-Chrome execution, OOPIF races, closed/declarative fixtures, performance targets (`§23.2`), & `.browser.test.ts` suites | **Validation required** | No live Chrome binary or benchmark run executed in this revision |
| Existing contracts (`neia.context-ir/1.1`, `neia.context-delta/1.1`, `neia.page-snapshot/1.1`, `neia.action-result/1.x`, `neia.bridge/1`) | **Implemented in repository** (5 schema files read; see §20.17) | TS/Python validators inspected (`ir.ts`, `types.ts`, `bridge/`, `backend/app/neia/`) |
| Proposed V1 standalone envelopes & extended fields (`§20.1`–`§20.15`) | **Specified** | Preserves `1.x` & `neia.bridge/1` compatibility |
| Playwright/Puppeteer harnesses, Browser Use research, expanded `DOMSnapshot` rects, Cloud Browser adapters, Blink fork | **Experimental / optional** (or Deferred) | Not required for Local Browser MVP |

## Final Completion Report

### What is finalized
- Local Browser MVP, dedicated profile, Stock Chrome + `--remote-debugging-pipe` CDP.
- CDP-first inspection (`DOM.getDocument({ pierce: true })` + `DOM.describeNode` structure, `Accessibility` semantics, `DOMSnapshot` `visibility`/`opacity`), with supporting `attachShadow` hook fallback (`runImmediately: true`).
- Lightweight task context (`neia.context-ir/1.1`), on-demand visual grounding, safe action execution, and security authority separation.

### What is proposed in this V1 specification
- Extended standalone `1.0.0` schema envelopes in Chapter 20.
- Extended hook integrity metadata (`version`, `sequence`, `installTime`, `degraded`, `unsupported`) mapped cleanly against implemented `HookStatus`.
- Quantitative initial performance budgets (`§23.2`) and Phase 10 benchmark gates.

### What is implemented in the inspected repository
- The components and TS/Python bridge modules named above exist in `neia/` and `backend/app/neia/`.

### What was verified in this specification revision
- **Code checks (read from `callisto-echo.zip`):** `pierce: true` inspection and hook fallback (`perception/inspect.ts`), `DOMSnapshot` limited to `visibility`/`opacity` (`context/extract.ts`), `runImmediately: true` (`infra/targets.ts`), `HookStatus` (`types.ts`), naming precedence (`toElement`).
- **Paths:** every full `neia/` and `backend/` file path named in this document exists.
- **Tests:** `npm run test:neia`, Node v22.23.5, exit code 0: 186 tests passed, 0 failed, 0 skipped.
- **Browser suites:** 7 suites reported `SKIP` (no Chrome available): action engine, blocking, browser integration, context engine, Prompt 4 enforcement, evidence harness, session audit. Results **pending**.
- **Not run:** typecheck, build, Python tests, benchmarks.
- **Not supplied:** original Prompt 5/5 text.

## Post-authoring Debug Review & Verification Traceability

### Traceability Table (Fix Prompt / Prompt 5 Alignment)

| Requirement | Spec Section(s) | Status |
|---|---|---|
| A1 Closed Shadow DOM | §1, §7, §11, §24.2 | **Met** in code and text; live Chrome pending |
| A2 Primary structural source | §1, §7, §12.1 | **Met** |
| A3 Preload behaviour | §6, §9 | **Met** |
| A4 Hook status and records | §8.1, §20.3, §20.4 | **Met** |
| A5 Naming precedence | §12.3 | **Met** |
| B1 17 component specifications | §4–§19 | **Met** |
| B2 13 technologies, 8 points, opened sources | §24.3 | **Partial**: no opened source for Chromium, screenshot grounding, incremental extraction; others read as excerpts |
| B3 5 approaches, 16 criteria | §24.2 | **Met** |
| B4 16 module designs | §27.5 | **Met** |
| B5 Data contracts | §20 | **Met**; context-ir additive-field gap recorded in §20.17 |
| B6 Roadmap | §28 | **Met** |
| B7 Status labels | Global | **Met** for components and contracts |
| Verification 1 unit tests | Completion Report | **Met** |
| Verification 2 browser suites | Completion Report | **Pending** (no Chrome) |
| Verification 3 JSON, 4 paths | Completion Report | **Met** |
| Verification 5 original Prompt 5 trace | This table | **Partial** (text not supplied) |
