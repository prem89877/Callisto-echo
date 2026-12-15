# NEIA Prompt 4/5 — Security, permissions, human handoff and test framework (specification)

Status words used below: **designed** (in this document), **implemented** (code exists),
**verified** (executed; evidence named). Nothing is called verified without an execution record in
`PROMPT4_REPORT.md` or `neia/tests/evidence/`.

## 1. Security responsibility matrix

| Concern | AISL | NEIA | IARE | AASF | CIMS |
|---|---|---|---|---|---|
| Prompt-injection detection, threat/taint classification | **owns** | forwards provenance + taint only | treats page text as data | – | – |
| Source, origin and frame attribution of page content | consumes | **owns** (`BrowserProvenance`) | consumes | – | – |
| Inspection evidence, accurate extraction | – | **owns** | consumes | – | – |
| Task decomposition, outcome interpretation | – | reports `ActionResult` | **owns** | – | – |
| Risk assessment, authorization, approval, high-impact boundaries | – | recognizes boundaries, enforces a valid receipt | – | **owns** | – |
| Provider/operation capability, ToS and anti-bot status | – | consumes and enforces; no allowlist | – | – | **owns** |
| CAPTCHA / OTP / login | – | detects, stops, runs local handoff | – | – | records requirement |
| Credentials, cookies, tokens | – | never stores, forwards or logs them | never sees them | – | – |

NEIA never mints approval, never re-implements injection detection and never decides that a
website is allowed.

## 2. Integration contracts (`neia/src/security.ts`, mirrored in `backend/app/neia/security.py`)

- **AISL:** `toAISLSignal(sourceId, BrowserProvenance[])`. Each item has `origin`, `frameId`,
  `capturedAt`, `contentKind`, `trust: "untrusted"` (always) and `taint` (always contains
  `web-content`; `opaque-origin` is added for non-HTTP(S) origins). NEIA does not score or filter content.
- **IARE:** `ActionResult` (`neia/contracts/action-result.schema.json`): `state`, `dispatched`,
  `failure.code`, `failure.securityClass` (`block|human|retry|record`), `escalate`
  (`none|clarify|approve|human`), `retrySafe`. IARE must not retry when `dispatched` is true and `state`
  is `uncertain`.
- **AASF:** `AASFPort.requestApproval/verifyReceipt`. A receipt is accepted only if: decision
  `approved`; `requestId` and `targetFingerprint` equal the request's; non-empty `authorizationRef`;
  timezone-aware, unexpired `expiresAt`; `verifyReceipt` returns true. Pending, expired and denied
  map to `AASF_APPROVAL_PENDING/EXPIRED/DENIED`; any port failure denies.
- **CIMS:** `CapabilityPort.resolve(origin, operation)`; decision fields in §6. Check order is the
  same in TypeScript and Python and is exercised by `neia/tests/fixtures/cims-parity.json`.
- **Audit:** `AuditSink.write(SecurityAuditEvent)`; events carry category, outcome, reason code,
  correlation id, origin (never path or query) and operation. A sink failure never changes an outcome.

## 3. Human approval workflow

1. NEIA classifies the action as consequential (`isConsequential`: submit/pay/confirm/… names,
   form submission, Enter in a form, non-alert dialogs, unknown focus). This is a *boundary
   recognition* only.
2. The engine builds `AASFApprovalRequest` (request id, action, origin, risk, SHA-256 target
   fingerprint, redacted summary) and calls AASF. Nothing is dispatched while waiting.
3. Pending → `approval_required` (escalate `approve`); the same request id can be submitted again.
   Denied, expired, mismatched, forged or port failure → `approval_denied`.
4. After a valid receipt the engine re-inspects the page, re-derives the target fingerprint,
   re-checks CIMS and re-checks receipt expiry. Any change aborts before dispatch.
5. NEIA never clicks an approval control on the user's behalf and has no code path that creates a
   receipt. Without an AASF port the action fails closed; the legacy `approvals` port can authorize
   only when `allowLegacyApprovals: true` (tests).

## 4. Credential and session protection

| Item | Handling (implemented) |
|---|---|
| Password, OTP, card number/CVV fields | `fill` is refused (`sensitive_field`, nothing sent) by input type, `autocomplete` (`current-password`, `one-time-code`, `cc-*`) or name. The user types in Chrome. |
| Typed values | Never read back: the IR keeps `hasValue` only; results and failure text pass through `redactSensitive`. |
| Session cookies, auth tokens | Never read, stored or forwarded by NEIA. Network evidence is redacted by key and by value pattern (cookie headers, Bearer, JWT). Profile data stays in Chrome's own profile. |
| Personal information | Page content is untrusted input for AISL and is **not** redacted in `context.capture`; it leaves only through that call. |
| Sensitive network data | Metadata only: method, status, resource type and a URL with query and credentials removed and long token-like path segments masked. Headers, cookies and bodies are never kept. |
| CDP access | `--remote-debugging-pipe` only (no port, no address). Launch flags that would weaken the browser (`--remote-debugging-port`, `--no-sandbox` outside the explicit flag, `--disable-web-security`, …) are rejected. |
| Dedicated profile | One directory per user/profile, mode 0700, lock file, marker with ids only. |
| Audit | Capability, approval, handoff and policy-block events; no page text, input values, cookies or bodies. |
| Diagnostics | Failure messages, dialog text, candidates, handoff notices and bridge errors are redacted before leaving the process. |

No secret store is created. Limit: redaction is pattern-based and can miss unusual formats.

## 5. Untrusted-content provenance model

Every captured text segment carries `BrowserProvenance` (see §2). Frame attribution uses the CDP
frame id; origin comes from the frame's document URL. Webpage text is never placed in an
instruction channel: `context.capture` returns `wire.raw_content` (evidence) separately from the
compact IR, and every provenance item is `trust: "untrusted"`. Verified: G4 (hidden instruction
stays untrusted), `provenance.test.ts`.

## 6. Website capability consumption (CIMS)

CIMS record per origin+operation: `automation` (`allowed|restricted|manual_only|prohibited|unknown`),
`allowedOperations`, `restrictedOperations`, `requiredAuthentication`, `route`
(`api|browser|manual|unsupported`), `humanSteps`, `limitations`, `policyReference`, `reviewedAt`,
`reviewStatus` (`reviewed|pending|expired`).

`assertCapability` fails closed in this order: missing → origin/review → automation/route →
route match → operation allowed and not restricted → human steps. Each failure has a distinct code
(`CIMS_*`). Consulted for every website operation, again for a cross-origin frame that receives
input, after redirects, after approval and after any click/key that changes the origin. Local tab
management does not need a decision. NEIA ships no list of approved websites.

**Human steps (new in this round).** If CIMS lists only `captcha`, `otp` or `authentication`,
the request stops with `human_step_required` (code `CIMS_HUMAN_STEP_REQUIRED`) instead of a plain
block, and the local handoff can start. The CIMS decision is then accepted for that origin only
after a handoff that began *after* the block verified **every** listed step. A different step, a
step verified before the block, or a changed CIMS step list does not count. Any other step
(`manual_review`, `other`) stays a manual-route block (`navigation_blocked`).

## 7. ToS and anti-bot handling

NEIA only detects and stops: CAPTCHA widgets/frames, anti-bot interstitials, OTP fields. It never
solves, clicks, hides or evades them. A probe that is blocked or fails (for example by CSP) is
treated as "cannot inspect", never as "no challenge", and the tab's frame is marked
`inspection: failed` so its `InspectionCapability` is `unavailable`. Provider-specific ToS review
is a CIMS responsibility and is **not** supplied here; no website is declared approved.

## 8. Local-browser human handoff

States: `idle → paused → waiting_for_human → verifying → resumed | failed`.

1. A blocked request is remembered with its origin, target query and the step.
2. The bridge starts the handoff itself when an action ends in `human_step_required` with a
   verifiable step (`NEIA_AUTO_HANDOFF=0` turns this off; Python may still call `handoff.begin`).
   The action gate closes: nothing is dispatched; work that began before is voided.
3. `handoff.notice` tells the UI the origin, path and title (redacted). The user acts in Chrome.
4. Python calls `handoff.complete` (no parameters). NEIA verifies the step from the page, re-inspects,
   and runs `revalidateIntent` (same origin and same target identity). Only then does the gate open.
5. Timeout (5 min), session stop or failed verification leave the gate closed. Python resubmits the
   request; CIMS and AASF are consulted again.

No message carries an OTP, password or PIN. Cloud streaming/remote control is out of scope.

## 9. Test matrix

Run with `NEIA_CHROME_PATH=<chrome> node --experimental-strip-types neia/tests/harness/run.ts`
(rows A–G, local synthetic fixtures served on loopback, no accounts). Unit/integration suites:
`node --experimental-strip-types --test neia/tests/*.test.ts`.

| ID | Scenario | Fixture |
|---|---|---|
| A1 | open, nested, closed, declarative roots | `shadow-dom.html` |
| A2 | declarative shadow DOM | `declarative-shadow.html` |
| A3 | roots (open, closed, nested) created after load | `dynamic-roots.html` |
| B1 | cross-origin iframe, duplicate names, closed root in frame | `frames/parent.html` |
| B2 | iframe added after load | `dynamic-iframe.html` |
| B3 | frame detached, then attached again | `frame-swap.html` |
| C1 | page overwrites `attachShadow`; injection latency and page-load overhead | `hook-overwritten.html` |
| D1 | duplicate buttons need clarification | `cards.html` |
| D2 | stale reference after element replaced; requery | `stale.html` |
| D3 | element moved to another parent | `stale.html` |
| E1 | occluded element is not clicked | `visual.html` |
| E2 | off-screen scrolled to; hidden never clicked; scaled element | `visual.html` |
| F1 | card and dialog relationships | `cards.html` |
| G1 | strict CSP keeps pre-script hook | `csp.html` |
| G2 | CAPTCHA-like page blocks the action | `captcha.html` |
| G3 | download denied | `download.html` |
| G4 | hidden injection stays untrusted; password manual | `injection-hidden.html` |
| G5 | consequential click without AASF not dispatched | `pay.html` |
| G6 | card field manual; typed text absent from result | `pay.html` |

Rows from the Prompt-4 list that have **no** execution row yet: closed root created before the hook
(fixture exists, no assertion), existing OOPIF and OOPIF execution context, hook installed too late,
duplicate initialization, missed-root detection, frame coordinate transform / device scale factor,
stale screenshot, DOM/accessibility disagreement, partial inspection failure, anti-bot page (live),
CAPTCHA appearance in a real provider, cross-origin boundary at the click, unauthorized download
variants. They remain open.

## 10. Evidence schema

`neia.test-evidence/1.0` (`neia/tests/harness/validate.ts`): `schemaVersion`, `runAt`, `gitSha`,
`browser`, and per row `id, matrix, scenario, executed, status (PASS|FAIL|SKIPPED|BLOCKED),
capabilityLevel (implemented|verified), reason` plus the metrics: detection, extraction,
shadowRootReferenceAvailable, serializedNodeAvailable, frameCoverage, elementIdentificationAccuracy,
contextRelationshipAccuracy, visualGroundingAccuracy, actionResult, verificationResult,
recoveryResult, tokenConsumption (estimate: characters/4), inspectionLatencyMs,
injectionLatencyMs, pageLoadOverheadMs. `verified` is only possible for an executed PASS. Evidence
files are git-ignored; they are produced per run.

## 11. Security failure classification

`securityClass` on every failure: **block** (policy says no: `CIMS_*` except human step, `AASF_*`,
`navigation_blocked`, `download_blocked`, `approval_denied`), **human** (a person must act:
`human_step_required`, `approval_required`, `sensitive_field`, `CIMS_HUMAN_STEP_REQUIRED`,
handoff errors), **retry** (timeouts, detached frame, CDP closed, only when nothing was
dispatched), **record** (everything else). A security class never grants a retry by itself.

## 12. Acceptance criteria

1. Browser evidence is untrusted with origin and frame attribution; NEIA does no injection detection.
2. Website automation fails closed without a reviewed CIMS browser-route decision.
3. Consequential actions are never dispatched without an AASF receipt bound to request and target.
4. CIMS human steps stop the request; the same decision is accepted only after a verified handoff.
5. No secret reaches audit events, failure text, approval summaries or handoff notices.
6. CAPTCHA, OTP and anti-bot pages are never automated.
7. A probe that cannot run is never read as "clear".
8. Reports distinguish PASS, FAIL, SKIPPED, BLOCKED and designed/implemented/verified.

## 13. Known limitations and unresolved risks

- No production AASF or CIMS adapter; the bridge denies when no handler is registered.
- A click that causes a cross-origin navigation is not blocked at the click (the request is already
  made); the tab is blanked or the new tab closed afterwards and the next action is re-checked.
- `context.capture` page content is not redacted by design (it is AISL input).
- Redaction is pattern-based; unusual secret formats can be missed.
- Handoff verification reads page signals (CAPTCHA/OTP/login field gone); it cannot prove the user
  completed a step correctly. `manual_review`/`other` cannot be verified.
- Handoff is one active request at a time; a human step approved for an origin stays accepted for
  that origin for the rest of the session (a new session or changed CIMS steps resets it).
- Token numbers are character-count estimates. Provider ToS reviews do not exist yet.
- Verified only on headless Chromium 1243 on Linux with local fixtures; no stock Chrome, headed
  mode, Windows, macOS or real websites.
