/**
 * INSPECT -> PLAN -> ACT -> VERIFY -> RECOVER. Deterministic: no model call happens here.
 * A query target is resolved on a fresh capture (uniqueness must hold now); an elementId
 * target only re-inspects that element.
 */
import type { ApprovalPort } from "../agent/ports.ts";
import type { CdpConnection } from "../cdp/connection.ts";
import type { ContextEngine } from "../context/engine.ts";
import type { ContextIR, IRElement } from "../context/ir.ts";
import { isFresh, locateElement } from "../context/visual.ts";
import { redactUrl } from "../errors.ts";
import { detectChallenges, inspectFamily, type ChallengeKind } from "../infra/challenge.ts";
import type { DownloadGuard } from "../infra/downloads.ts";
import type { ActionGate } from "../infra/handoff.ts";
import {
  assertCapability, auditEvent, obtainAASFApproval, redactSensitive, SecurityBoundaryError,
  targetFingerprint, type AASFApprovalReceipt, type AASFPort, type AuditSink, type CapabilityPort,
  type HumanStep, type SecurityAuditEvent,
} from "../security.ts";
import type { TargetManager } from "../infra/targets.ts";
import { DialogMonitor, networkSince, watchMutations, type MutationWatch } from "./observe.ts";
import { isConsequential, isSensitiveField, navigationProblem } from "./policy.ts";
import { call, FACTS, FOCUS, GROUP, HAS_TEXT, resolveObject, SELECT, type Facts } from "./probe.ts";
import { classify, mayRetry, securityClassOf, STRATEGIES } from "./recovery.ts";
import {
  describeElement, identityConfidence, matches, resolveQuery, sameIdentity, toCandidate,
  type ResolvedBy,
} from "./resolve.ts";
import {
  ACTION_VERSION, ActionFailure, emptyEvidence, type ActionRequest, type ActionResult,
  type ActionState,
  type Expectation, type KeyName, type Target, type TargetQuery,
} from "./types.ts";

/** Browser operations owned by BrowserSession. */
export interface SessionPort {
  navigate(targetId: string, url: string, timeoutMs?: number): Promise<void>;
  newTab(): Promise<string>;
  activateTab(targetId: string): Promise<void>;
  closeTab(targetId: string): Promise<void>;
}

export interface ActionOptions {
  /**
   * AASF is the only authorization source for consequential actions. Without it they are
   * never dispatched (unless the test-only legacy path below is enabled).
   */
  aasf?: AASFPort;
  /** Receives audit events (no page text, input values, cookies or bodies). Failures are ignored. */
  audit?: AuditSink;
  /**
   * Legacy summary-only approval port: no receipt, no target binding, no expiry. It cannot
   * authorize consequential actions unless `allowLegacyApprovals` is explicitly true.
   */
  approvals?: ApprovalPort;
  /** Tests only. Never enable in production. */
  allowLegacyApprovals?: boolean;
  /** Tests and intranet deployments only. */
  allowPrivateHosts?: boolean;
  /** CIMS-owned provider capability lookup; required by default for website operations. */
  capabilities?: CapabilityPort;
  /** Explicit test-only escape hatch; never disable in production. */
  requireCapabilities?: boolean;
  /** Closed while the user is acting in the browser; nothing is dispatched then. */
  gate?: ActionGate;
  /** Downloads are denied by this guard; an action that triggers one fails. */
  downloads?: Pick<DownloadGuard, "mark" | "blockedSince">;
  /** CAPTCHA / anti-bot / OTP check before element and key actions. Default on. */
  detectChallenges?: boolean;
}

/** What a challenge-blocked request was aiming at, so a handoff can re-check it. No typed values. */
export interface BlockedRequest {
  targetId: string;
  kind: ActionRequest["kind"];
  query?: TargetQuery;
  origin: string;
  /** The human step that blocked it, so the bridge can start the local handoff itself. */
  step?: HumanStep;
}

/** Steps whose completion NEIA can verify from the page (see HandoffController.verify). */
const VERIFIABLE_STEPS: ReadonlySet<string> = new Set(["captcha", "otp", "authentication"]);
const STEP_OF: Record<ChallengeKind, HumanStep> =
  { captcha: "captcha", anti_bot: "captcha", otp: "otp", authentication: "authentication" };

/** Password fields alone are ordinary login pages and do not block. */
const BLOCKING: ReadonlySet<ChallengeKind> = new Set<ChallengeKind>(["captcha", "anti_bot", "otp"]);

const KEYS: Record<KeyName, [key: string, code: string, vk: number, text?: string]> = {
  Enter: ["Enter", "Enter", 13, "\r"], Tab: ["Tab", "Tab", 9], Escape: ["Escape", "Escape", 27],
  Backspace: ["Backspace", "Backspace", 8], Delete: ["Delete", "Delete", 46],
  Space: [" ", "Space", 32, " "], Home: ["Home", "Home", 36], End: ["End", "End", 35],
  PageUp: ["PageUp", "PageUp", 33], PageDown: ["PageDown", "PageDown", 34],
  ArrowUp: ["ArrowUp", "ArrowUp", 38], ArrowDown: ["ArrowDown", "ArrowDown", 40],
  ArrowLeft: ["ArrowLeft", "ArrowLeft", 37], ArrowRight: ["ArrowRight", "ArrowRight", 39],
};

/** Origin of a page URL, or "" when it has none (about:blank, opaque origins). */
function originOf(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.origin : "";
  } catch {
    return "";
  }
}

const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const MAX_ATTEMPTS = 2;

interface Found {
  element: IRElement;
  how: ResolvedBy;
  ir: ContextIR;
  sessionId: string;
  objectId: string;
}

export class ActionEngine {
  private readonly session: SessionPort;
  private readonly cdp: CdpConnection;
  private readonly targets: TargetManager;
  private readonly context: ContextEngine;
  private readonly options: ActionOptions;
  private readonly dialogs: DialogMonitor;
  private readonly dispatchedIds = new Set<string>();
  /** Consequential actions whose outcome is unknown, so approval text can say so. */
  private readonly unresolved = new Set<string>();
  private readonly queue = new Map<string, Promise<unknown>>();
  /** Gate epoch at the start of each attempt: a handoff in between voids the attempt. */
  private readonly epochs = new WeakMap<ActionResult, number>();
  private readonly blocked = new Map<string, BlockedRequest>();
  /** CIMS human steps awaiting a verified handoff, per origin. */
  private readonly humanNeeded = new Map<string, { key: string; after: number }>();

  constructor(
    session: SessionPort, cdp: CdpConnection, targets: TargetManager, context: ContextEngine,
    options: ActionOptions = {},
  ) {
    this.session = session;
    this.cdp = cdp;
    this.targets = targets;
    this.context = context;
    this.options = options;
    this.dialogs = new DialogMonitor(cdp);
  }

  /** Never throws for a failed action: the result carries the classification. */
  execute(request: ActionRequest): Promise<ActionResult> {
    const run = () => this.run(request);
    const next = (this.queue.get(request.targetId) ?? Promise.resolve()).then(run, run);
    this.queue.set(request.targetId, next);
    return next;
  }

  blockedRequest(requestId: string): BlockedRequest | undefined {
    return this.blocked.get(requestId);
  }

  /** Every dispatch passes here, after all waits (approval included). */
  private commit(result: ActionResult): void {
    const gate = this.options.gate;
    if (gate && (gate.isClosed || gate.epoch !== this.epochs.get(result))) this.handoffActive();
    result.dispatched = true;
  }

  private handoffActive(): never {
    throw new ActionFailure("human_step_required",
      "A human handoff is or was active; nothing was sent. Submit the request again afterwards.");
  }

  private async assertNoChallenge(request: ActionRequest): Promise<void> {
    if (this.options.detectChallenges === false) return;
    const { sessionId } = this.targets.page(request.targetId);
    const outcome = await inspectFamily(this.cdp,
      [sessionId, ...[...this.sessions(request.targetId)].filter((s) => s !== sessionId)]);
    const found = outcome.status === "ok"
      ? detectChallenges(outcome.signals).filter((k) => BLOCKING.has(k)) : [];
    if (outcome.status === "ok" && !found.length) return;
    // A blocked or failed probe is never read as "no challenge".
    const reason = outcome.status === "ok" ? `CHALLENGE_${found[0].toUpperCase()}` : outcome.reason;
    const origin = originOf(await this.url(request.targetId));
    // A page that cannot be probed (e.g. CSP) is recorded as not inspectable for this tab.
    if (outcome.status !== "ok") this.targets.frames?.setInspection(request.targetId, "failed");
    await this.remember(request, origin, outcome.status === "ok" ? STEP_OF[found[0]] : undefined);
    await this.audit("policy_block", "blocked", reason, request, origin || undefined);
    throw new ActionFailure("human_step_required", `${reason}: the user must act in the browser`);
  }

  private async remember(request: ActionRequest, origin: string, step?: HumanStep): Promise<void> {
    const target = "target" in request ? request.target : undefined;
    let query: TargetQuery | undefined;
    if (target && "query" in target) query = target.query;
    else if (target) {
      const held = this.context.current(request.targetId)?.elements.find((e) => e.id === target.elementId);
      if (!held) return; // nothing to re-check against, so no handoff for this request
      query = describeElement(held);
    }
    this.blocked.set(request.id,
      { targetId: request.targetId, kind: request.kind, ...(query ? { query } : {}), origin,
        ...(step ? { step } : {}) });
  }

  /** Origin of the element's frame when it differs from the tab's, else "". */
  private async foreignOrigin(targetId: string, element: IRElement): Promise<string> {
    const frame = originOf(this.targets.frames?.get(element.frameId)?.url ?? "");
    return frame && frame !== originOf(await this.url(targetId)) ? frame : "";
  }

  /** CIMS must allow the frame that receives the input, not only the tab around it. */
  private async checkFrameCapability(request: ActionRequest, element: IRElement): Promise<void> {
    const origin = await this.foreignOrigin(request.targetId, element);
    if (origin) await this.checkCapability(request, origin);
  }

  /** A click or key can leave the authorized origin. The request is already made; do not stay. */
  private async checkBoundary(
    request: ActionRequest, result: ActionResult, urlBefore: string,
  ): Promise<void> {
    const allowed = async (url: string): Promise<boolean> => {
      const origin = originOf(url);
      if (!origin || origin === originOf(urlBefore)) return true;
      if (navigationProblem(url, this.options.allowPrivateHosts)) return false;
      return this.checkCapability(request, url).then(() => true, () => false);
    };
    let denied = false;
    if (result.evidence.urlChanged && !(await allowed(await this.url(request.targetId)))) {
      await this.session.navigate(request.targetId, "about:blank").catch(() => {});
      denied = true;
    }
    for (const id of result.evidence.newTabs) {
      if (await allowed(await this.url(id).catch(() => ""))) continue;
      await this.session.closeTab(id).catch(() => {});
      denied = true;
    }
    if (denied) {
      throw new ActionFailure("navigation_blocked", "The action led to an origin CIMS does not authorize");
    }
  }

  private async run(request: ActionRequest): Promise<ActionResult> {
    const started = performance.now();
    const result: ActionResult = {
      schemaVersion: ACTION_VERSION, requestId: request.id, kind: request.kind, state: "failed",
      dispatched: false, consequential: request.consequential === true, failure: null,
      identity: null, elementId: null, candidates: [], evidence: emptyEvidence(),
      retrySafe: false, escalate: "none", attempts: 0, newTargetId: null,
      timings: { totalMs: 0, verifyMs: 0, captures: 0 },
    };
    let securityCode: string | undefined;
    while (result.attempts < MAX_ATTEMPTS) {
      result.attempts += 1;
      result.failure = null;
      securityCode = undefined;
      const mark = this.options.downloads?.mark() ?? 0;
      this.epochs.set(result, this.options.gate?.epoch ?? 0);
      try {
        if (this.dispatchedIds.has(request.id)) {
          throw new ActionFailure("duplicate_request", "This request id was already dispatched");
        }
        if (this.options.gate?.isClosed) this.handoffActive();
        await this.checkCapability(request);
        await this.perform(request, result);
      } catch (error) {
        const failure = classify(error);
        // Failure text can echo page data; it never leaves this engine unredacted.
        result.failure = { code: failure.code, message: redactSensitive(failure.message) as string };
        if (error instanceof ActionFailure) {
          result.candidates = error.candidates;
          securityCode = error.securityCode;
        }
        // After input was sent an error says nothing about whether it took effect.
        result.state = result.dispatched ? "uncertain" : "failed";
      } finally {
        await this.release(request.targetId);
      }
      if (result.dispatched && this.options.downloads?.blockedSince(mark).length) {
        result.failure = { code: "download_blocked", message: "A download was denied" };
        securityCode = undefined;
        result.state = result.consequential ? "uncertain" : "failed";
      }
      const code = result.failure?.code;
      if (!code || !mayRetry(code, request.kind, result.dispatched, result.consequential)) break;
      if (result.attempts < MAX_ATTEMPTS) await sleep(300); // let overlays and re-renders settle
    }
    if (result.dispatched) this.dispatchedIds.add(request.id);
    const code = result.failure?.code;
    result.retrySafe = !result.dispatched && !!code && STRATEGIES[code].retry;
    if (code) result.escalate = STRATEGIES[code].escalate;
    if (result.state === "uncertain") result.escalate = "human";
    if (result.failure) {
      result.failure.securityClass = securityClassOf(result.failure.code, result.dispatched, securityCode);
    }
    this.redact(result);
    result.timings.totalMs = Math.round(performance.now() - started);
    return result;
  }

  /** Every page-derived string leaves redacted. Matching and fingerprints used the raw values. */
  private redact(result: ActionResult): void {
    const { jsDialog, network } = result.evidence;
    result.evidence.jsDialog = jsDialog
      ? { type: jsDialog.type, message: redactSensitive(jsDialog.message) as string } : null;
    result.evidence.network = redactSensitive(network) as typeof network;
    result.candidates = redactSensitive(result.candidates) as typeof result.candidates;
    if (result.identity) result.identity = redactSensitive(result.identity) as typeof result.identity;
  }

  private async audit(
    category: SecurityAuditEvent["category"], outcome: SecurityAuditEvent["outcome"],
    reasonCode: string, request: ActionRequest, origin?: string,
  ): Promise<void> {
    if (!this.options.audit) return;
    try {
      await this.options.audit.write(auditEvent(category, outcome, reasonCode, request.id,
        { origin, operation: request.kind }));
    } catch { /* an audit sink failure must never change or block the action */ }
  }

  /** Consume CIMS decisions. Local tab-management operations do not automate a website. */
  private async checkCapability(request: ActionRequest, overrideUrl?: string): Promise<void> {
    if (request.kind === "close_tab" || request.kind === "switch_tab") return;
    if (request.kind === "new_tab" && !request.url) return;
    const strict = this.options.requireCapabilities !== false;

    const candidate = overrideUrl ?? (request.kind === "navigate" || request.kind === "new_tab"
      ? (request.url ?? "")
      : await this.url(request.targetId));

    const deny = async (code: string, message: string, origin?: string): Promise<void> => {
      if (!strict) return;
      await this.audit("capability", "blocked", code, request, origin);
      throw new ActionFailure("navigation_blocked", message, [], code);
    };

    if (!candidate) return deny("CIMS_CONTEXT_MISSING", "CIMS capability context is unavailable");
    let parsed: URL;
    try {
      parsed = new URL(candidate);
    } catch {
      return deny("CIMS_URL_INVALID", "CIMS capability target URL is invalid");
    }
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.origin === "null") {
      return deny("CIMS_ORIGIN_UNSUPPORTED", "CIMS capability requires an HTTP(S) origin");
    }
    if (!this.options.capabilities) {
      return deny("CIMS_ADAPTER_REQUIRED", "CIMS capability adapter is required", parsed.origin);
    }

    try {
      const capability = await this.options.capabilities.resolve(parsed.origin, request.kind);
      try {
        assertCapability(capability, parsed.origin, request.kind, "browser");
      } catch (error) {
        if (!(error instanceof SecurityBoundaryError) || !error.humanSteps) throw error;
        await this.humanStepGate(request, parsed.origin, error.humanSteps, capability, error);
      }
    } catch (error) {
      if (error instanceof ActionFailure) throw error;
      const code = error instanceof SecurityBoundaryError ? error.code : "CIMS_LOOKUP_FAILED";
      await this.audit("capability", "blocked", code, request, parsed.origin);
      throw new ActionFailure(
        "navigation_blocked", "CIMS does not authorize this browser operation", [], code);
    }
    await this.audit("capability", "allowed", "CIMS_ALLOWED", request, parsed.origin);
  }

  /**
   * CIMS lists human steps (OTP, CAPTCHA, login) the user must do first. If NEIA can verify
   * them, the request stops with human_step_required and the local handoff can run; once the
   * handoff verified every listed step, the same CIMS decision is accepted for this origin.
   * Any other step stays a manual-route block.
   */
  private async humanStepGate(
    request: ActionRequest, origin: string, steps: HumanStep[],
    capability: Parameters<typeof assertCapability>[0], cause: SecurityBoundaryError,
  ): Promise<void> {
    const gate = this.options.gate;
    const key = [...new Set(steps)].sort().join(",");
    const record = this.humanNeeded.get(origin);
    if (gate && steps.every((s) => VERIFIABLE_STEPS.has(s)) && record?.key === key
      && gate.verifiedSince(record.after, steps)) {
      assertCapability(capability, origin, request.kind, "browser", { humanStepsDone: true });
      return;
    }
    if (!gate || !steps.every((s) => VERIFIABLE_STEPS.has(s))) throw cause;
    if (record?.key !== key) this.humanNeeded.set(origin, { key, after: gate.mark() });
    await this.remember(request, origin, steps[0]);
    await this.audit("capability", "blocked", "CIMS_HUMAN_STEP_REQUIRED", request, origin);
    throw new ActionFailure("human_step_required",
      "CIMS requires a human step first; complete it in the browser", [], "CIMS_HUMAN_STEP_REQUIRED");
  }

  private perform(request: ActionRequest, result: ActionResult): Promise<void> {
    if (request.kind === "dialog") return this.handleDialog(request, result);
    if (request.kind === "close_tab" || request.kind === "switch_tab" || request.kind === "new_tab") {
      return this.tabs(request, result);
    }
    const blocked = this.dialogs.pending(this.sessions(request.targetId));
    if (blocked) {
      result.evidence.jsDialog = blocked.dialog;
      throw new ActionFailure("unexpected_dialog", "A browser dialog is open; handle it first");
    }
    if (request.kind === "navigate") return this.navigate(request, result);
    if (request.kind === "wait") return this.wait(request, result);
    if (!("target" in request) || !request.target) return this.untargeted(request, result);
    return this.onElement(request, request.target, result);
  }

  // ---- INSPECT ------------------------------------------------------------------------------

  private async capture(targetId: string, result: ActionResult): Promise<ContextIR> {
    result.timings.captures += 1;
    return (await this.context.capture(targetId)).ir;
  }

  private async inspect(targetId: string, target: Target, result: ActionResult): Promise<Found> {
    let ir: ContextIR;
    let element: IRElement;
    let how: ResolvedBy;
    if ("query" in target) {
      ir = await this.capture(targetId, result);
      element = resolveQuery(ir, target.query);
      how = "query";
    } else {
      const held = this.context.current(targetId);
      const previous = held?.elements.find((e) => e.id === target.elementId);
      if (!held || !previous) {
        throw new ActionFailure("stale_reference", "Unknown element reference; inspect again");
      }
      const checked = await this.context.reconcile(targetId, previous.id);
      if (checked.element) {
        if (checked.needsClarification) {
          throw new ActionFailure("layout_changed", "The element now has a different name or role");
        }
        [ir, element, how] = [held, checked.element, "reference"];
      } else {
        ir = await this.capture(targetId, result);
        element = resolveQuery(ir, describeElement(previous));
        how = "re_resolved";
      }
    }
    const frame = this.targets.frames.get(element.frameId);
    if (!frame) throw new ActionFailure("frame_detached", "The element's frame is gone");
    if (frame.generation !== element.generation) {
      throw new ActionFailure("frame_detached", "The frame loaded a new document");
    }
    const objectId = await resolveObject(this.cdp, frame.sessionId, element.backendNodeId)
      .catch(() => {
        throw new ActionFailure("element_not_found", "The element left the document");
      });
    return { element, how, ir, sessionId: frame.sessionId, objectId };
  }

  private facts(found: Found): Promise<Facts> {
    return call(this.cdp, found.sessionId, found.objectId, FACTS);
  }

  private async locate(targetId: string, element: IRElement) {
    const family = this.targets.frames.list(this.sessions(targetId));
    const located = await locateElement(
      this.cdp, this.targets.frames, family, this.targets.page(targetId).sessionId, element,
      { scroll: true },
    );
    if (located.status !== "located") {
      throw new ActionFailure("not_interactable", `Element is ${located.status}`);
    }
    return located;
  }

  // ---- PLAN + ACT + VERIFY ------------------------------------------------------------------

  private async onElement(
    request: ActionRequest, target: Target, result: ActionResult,
  ): Promise<void> {
    const { targetId, kind } = request;
    // Before INSPECT: a challenge page may no longer contain the target at all.
    if (kind !== "scroll") await this.assertNoChallenge(request);
    this.assertScreenshotCurrent(request);
    let found = await this.inspect(targetId, target, result);
    const { element } = found;
    result.elementId = element.id;
    if (request.visualEvidence && request.visualEvidence.elementId !== element.id) {
      throw new ActionFailure("stale_reference", "The screenshot shows a different element; take a new one");
    }
    result.identity = identityConfidence(
      element, found.ir, found.how, "query" in target ? target.query : undefined,
    );
    const facts = await this.facts(found);
    if (!facts.connected) throw new ActionFailure("element_not_found", "Element is detached");
    const key = request.kind === "press" ? request.key : undefined;
    result.consequential ||= isConsequential(
      kind, [element.name, element.description ?? ""], facts, key,
    );

    this.assertHookTrusted(found.ir, element, result.consequential);
    this.assertLabelMatchesText(found.ir, element);
    if (result.identity.level === "low") {
      throw new ActionFailure("low_confidence", result.identity.reasons.join("; "));
    }
    if (kind !== "scroll") {
      if (!facts.visible) throw new ActionFailure("not_interactable", "Element is hidden");
      if (facts.disabled) throw new ActionFailure("not_interactable", "Element is disabled");
    }
    if (request.kind === "fill" || request.kind === "type") {
      if (isSensitiveField(facts, element.name)) {
        throw new ActionFailure("sensitive_field", "The user must enter secrets manually");
      }
      if (!facts.editable || facts.readOnly) {
        throw new ActionFailure("not_interactable", "Element does not accept text");
      }
    }
    if (request.kind === "select") {
      const state = await call(this.cdp, found.sessionId, found.objectId, SELECT,
        [request.values, false]);
      if (state === "not_select" || state === "no_option") {
        throw new ActionFailure("not_interactable", `Cannot select: ${state}`);
      }
    }

    await this.checkFrameCapability(request, element);
    if (result.consequential) {
      found = await this.approve(request, found, result);
      // Recheck the provider policy after the human approval wait and before dispatch.
      await this.checkCapability(request);
      await this.checkFrameCapability(request, found.element);
      await this.assertNoChallenge(request);
    }

    if (kind === "scroll") {
      await this.locate(targetId, found.element);
      this.commit(result);
      result.state = "verified";
      return;
    }

    const before = await this.facts(found);
    const alreadyTrue = request.expect
      ? await this.holds(targetId, request.expect, found.element, result) : false;
    const pressing = kind === "click" || kind === "press";
    const point = kind === "click" ? await this.locate(targetId, found.element) : null;
    if (point && point.hitTest !== "target") {
      // "unknown" is treated like occluded: never click blind.
      throw new ActionFailure("occluded", `Hit test at the click point: ${point.hitTest}`);
    }
    const family = this.sessions(targetId);
    const pages = new Set(this.targets.pages().map((p) => p.targetId));
    const urlBefore = await this.url(targetId);
    const mark = this.targets.networkMark;
    const watch = await watchMutations(this.cdp, found.sessionId, found.objectId);
    const pageSession = this.targets.page(targetId).sessionId;

    if (request.kind === "click") {
      this.commit(result);
      await this.dialogs.race(() => this.click(pageSession, point!.center), family);
    } else if (request.kind === "press") {
      await this.focus(found, false);
      this.commit(result);
      await this.dialogs.race(() => this.key(pageSession, request.key), family);
    } else if (request.kind === "fill" || request.kind === "type") {
      await this.focus(found, request.kind === "fill");
      this.commit(result);
      await this.dialogs.race(() => request.kind === "fill" && request.text === ""
        ? this.key(pageSession, "Delete")
        : this.cdp.send("Input.insertText", { text: request.text }, pageSession), family);
    } else if (request.kind === "select") {
      this.commit(result);
      await this.dialogs.race(() => call(this.cdp, found.sessionId, found.objectId, SELECT,
        [request.values, true]), family);
    }
    result.state = "dispatched";

    // VERIFY
    const verifyStarted = performance.now();
    await sleep(pressing ? 100 : 0);
    let met: boolean | null = null;
    if (request.expect) {
      met = await this.poll(request.timeoutMs ?? 5_000, async () =>
        !this.dialogs.pending(family)
        && this.holds(targetId, request.expect!, found.element, result));
    }
    await this.gather(targetId, result, { watch, mark, pages, urlBefore, found });
    if (result.evidence.jsDialog) {
      result.state = "uncertain";
      throw new ActionFailure("unexpected_dialog", "The action opened a browser dialog");
    }

    let builtIn: boolean | null = null;
    if (!result.evidence.newDocument) {
      if (request.kind === "fill" || request.kind === "type") {
        builtIn = await call(this.cdp, found.sessionId, found.objectId, HAS_TEXT,
          [request.text, request.kind === "fill"]);
      } else if (request.kind === "select") {
        builtIn = (await call(this.cdp, found.sessionId, found.objectId, SELECT,
          [request.values, false])) === "selected";
      } else if (before.checkable && (kind === "click" || key === "Space")) {
        const after = await this.facts(found).catch(() => null);
        builtIn = after ? after.checked !== before.checked : null;
      }
    }
    this.conclude(result, met, builtIn, alreadyTrue);
    await this.checkBoundary(request, result, urlBefore);
    result.timings.verifyMs = Math.round(performance.now() - verifyStarted);
    if (result.consequential) {
      const fingerprint = JSON.stringify(describeElement(found.element));
      if ((result.state as ActionState) === "verified") this.unresolved.delete(fingerprint);
      else this.unresolved.add(fingerprint);
    }
  }

  /** `met`: caller's expectation. `builtIn`: the action's own criterion. */
  private conclude(
    result: ActionResult, met: boolean | null, builtIn: boolean | null, alreadyTrue: boolean,
  ): void {
    const e = result.evidence;
    const effect = e.urlChanged || e.newDocument || e.mutations > 0 || e.newTabs.length > 0
      || e.network.requests > 0 || builtIn === true;
    const unmet = met === false || (met === null && builtIn === false);
    if (unmet) {
      result.state = effect || result.consequential ? "uncertain" : "failed";
      result.failure = { code: "verification_failed", message: "Success criterion was not met" };
    } else if (met === true && !alreadyTrue) result.state = "verified";
    else if (met === null && builtIn === true) result.state = "verified";
    else if (!effect || result.consequential) result.state = "uncertain";
    // An expectation that already held before the action proves nothing.
    else result.state = "completed";
  }

  /** A screenshot is only evidence for the document and moment it was taken in. */
  private assertScreenshotCurrent(request: ActionRequest): void {
    const evidence = request.visualEvidence;
    if (evidence && !isFresh(evidence, this.targets.frames)) {
      throw new ActionFailure("stale_reference",
        "The screenshot is stale (the document changed or it is too old); take a new one");
    }
  }

  /**
   * Where the hook was replaced or arrived after the document, closed shadow content cannot be
   * trusted to be complete. Refuse what depends on it and every consequential action there.
   */
  private assertHookTrusted(ir: ContextIR, element: IRElement, consequential: boolean): void {
    const injection = ir.frames?.find((f) => f.frameId === element.frameId)?.injection;
    if (injection !== "tampered" && injection !== "after_load") return;
    if (consequential || element.inClosedShadow || element.shadowHosts.length > 0) {
      throw new ActionFailure("injection_failed",
        `The page instrumentation is ${injection}; this action is refused`);
    }
  }

  /** The accessible name is what NEIA matched on; if the visible text disagrees, ask first. */
  private assertLabelMatchesText(ir: ContextIR, element: IRElement): void {
    const mismatch = ir.warnings?.some(
      (w) => w.code === "label_text_mismatch" && w.elementId === element.id);
    if (mismatch) {
      throw new ActionFailure("dom_ax_mismatch",
        "The visible text and the accessible name differ; confirm which control is meant",
        [toCandidate(element)]);
    }
  }

  private async approve(
    request: ActionRequest, found: Found, result: ActionResult,
  ): Promise<Found> {
    if (result.identity!.level !== "high") {
      throw new ActionFailure("low_confidence",
        `Consequential action needs high identity confidence: ${result.identity!.reasons.join("; ")}`);
    }
    const { element } = found;
    const url = await this.url(request.targetId);
    const unknown = this.unresolved.has(JSON.stringify(describeElement(element)))
      ? " WARNING: an earlier attempt has an unknown outcome." : "";
    // Typed text is never included.
    const frameOrigin = await this.foreignOrigin(request.targetId, element);
    const identity = (e: IRElement) => JSON.stringify(describeElement(e))
      + (frameOrigin ? ` frame:${frameOrigin}` : "");
    const receipt = await this.authorize(
      request, originOf(url), identity(element),
      `${request.kind} ${element.role || element.tag} "${element.name}" on ${redactUrl(url)} `
      + `context ${JSON.stringify(element.context)}.${unknown}`,
    );
    // The page may have changed while the user decided: prove it is still the same thing.
    const ir = await this.capture(request.targetId, result);
    const now = ir.elements.find((e) => e.id === element.id);
    if (!now || !sameIdentity(element, now) || (await this.url(request.targetId)) !== url) {
      await this.audit("approval", "blocked", "TARGET_CHANGED_AFTER_APPROVAL", request, originOf(url));
      throw new ActionFailure("layout_changed", "The page changed after approval; nothing was sent");
    }
    if (receipt) {
      // The receipt is bound to the exact target: re-derive it from what is on the page now.
      this.assertReceiptStillValid(receipt);
      const again = await targetFingerprint(originOf(url), request.kind, identity(now));
      if (again !== receipt.targetFingerprint) {
        await this.audit("approval", "blocked", "AASF_RECEIPT_MISMATCH", request, originOf(url));
        throw new ActionFailure("layout_changed", "The approved target no longer matches; nothing was sent");
      }
    }
    return { ...found, element: now, ir };
  }

  private assertReceiptStillValid(receipt: AASFApprovalReceipt): void {
    const expiresMs = Date.parse(receipt.expiresAt ?? "");
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
      throw new ActionFailure("approval_denied", "The AASF approval expired before dispatch");
    }
  }

  /**
   * Consequential-action approval. AASF alone authorizes; NEIA only requests and verifies a
   * receipt bound to this request and target. Returns null only on the test-only legacy path.
   * A pending approval dispatches nothing: the same request id may be submitted again later.
   */
  private async authorize(
    request: ActionRequest, origin: string, identity: string, summary: string,
  ): Promise<AASFApprovalReceipt | null> {
    const safeSummary = redactSensitive(summary) as string;
    const aasf = this.options.aasf;
    if (!aasf) {
      if (!this.options.approvals) {
        throw new ActionFailure("approval_required", "No AASF approval port is configured");
      }
      if (this.options.allowLegacyApprovals !== true) {
        await this.audit("approval", "blocked", "AASF_PORT_REQUIRED", request, origin);
        throw new ActionFailure("approval_required",
          "A legacy approval port cannot authorize consequential actions; configure AASF");
      }
      const decision = await this.options.approvals.request(safeSummary);
      if (decision !== "approved") {
        await this.audit("approval", "blocked", "LEGACY_DENIED", request, origin);
        throw new ActionFailure("approval_denied", "The user did not approve the action");
      }
      await this.audit("approval", "allowed", "LEGACY_APPROVED_TEST_ONLY", request, origin);
      return null;
    }

    let fingerprint: string;
    try {
      fingerprint = await targetFingerprint(origin, request.kind, identity);
    } catch {
      throw new ActionFailure("approval_required", "AASF approval needs an HTTP(S) page origin");
    }
    await this.audit("approval", "pending", "AASF_APPROVAL_REQUESTED", request, origin);
    try {
      const receipt = await obtainAASFApproval(aasf, {
        requestId: request.id, action: request.kind, origin,
        // A floor only: AASF performs the real risk assessment and may require more.
        risk: "high", targetFingerprint: fingerprint, summary: safeSummary,
      });
      await this.audit("approval", "allowed", "AASF_APPROVED", request, origin);
      return receipt;
    } catch (error) {
      const code = error instanceof SecurityBoundaryError ? error.code : "AASF_PORT_FAILURE";
      const pending = code === "AASF_APPROVAL_PENDING";
      await this.audit("approval", pending ? "pending" : "blocked", code, request, origin);
      if (pending) {
        throw new ActionFailure("approval_required",
          "AASF approval is pending; nothing was sent. Submit the same request id after approval.",
          [], code);
      }
      throw new ActionFailure("approval_denied", `AASF did not authorize this action (${code})`, [], code);
    }
  }

  private async untargeted(request: ActionRequest, result: ActionResult): Promise<void> {
    const page = this.targets.page(request.targetId).sessionId;
    if (request.kind === "scroll") {
      const offset = async () => (await this.cdp.send("Page.getLayoutMetrics", {}, page))
        .cssVisualViewport.pageY as number;
      const before = await offset();
      this.commit(result);
      await this.cdp.send("Input.dispatchMouseEvent",
        { type: "mouseWheel", x: 5, y: 5, deltaX: 0, deltaY: request.deltaY ?? 600 }, page);
      const moved = await this.poll(request.timeoutMs ?? 1_000, async () => (await offset()) !== before);
      result.state = moved ? "verified" : "uncertain";
      return;
    }
    if (request.kind !== "press") {
      throw new ActionFailure("invalid_request", `${request.kind} needs a target`);
    }
    result.consequential ||= isConsequential("press", [], null, request.key);
    if (result.consequential) {
      throw new ActionFailure("invalid_request", `${request.key} needs an explicit target`);
    }
    await this.assertNoChallenge(request);
    const alreadyTrue = request.expect
      ? await this.holds(request.targetId, request.expect, null, result) : false;
    this.commit(result);
    await this.dialogs.race(() => this.key(page, request.key), this.sessions(request.targetId));
    const met = request.expect ? await this.poll(request.timeoutMs ?? 5_000, () =>
      this.holds(request.targetId, request.expect!, null, result)) : null;
    result.state = met && !alreadyTrue ? "verified" : "uncertain";
  }

  private async navigate(
    request: ActionRequest & { kind: "navigate" }, result: ActionResult,
  ): Promise<void> {
    const { targetId, url } = request;
    const problem = navigationProblem(url, this.options.allowPrivateHosts);
    if (problem) throw new ActionFailure(problem, "URL is not allowed by the navigation policy");
    const family = this.sessions(targetId);
    const pageSession = this.targets.page(targetId).sessionId;
    const mark = this.targets.networkMark;
    const urlBefore = await this.url(targetId);
    this.commit(result);
    await this.dialogs.race(
      () => this.session.navigate(targetId, url, request.timeoutMs ?? 30_000), family);
    const final = await this.url(targetId);
    result.evidence.network = networkSince(this.targets, mark, new Set([pageSession]));
    result.evidence.urlChanged = final !== urlBefore;
    result.evidence.newDocument = result.evidence.network.documentStatus !== null;
    // Redirects are checked after the fact; the request has already been made.
    if (navigationProblem(final, this.options.allowPrivateHosts)) {
      await this.session.navigate(targetId, "about:blank").catch(() => {});
      throw new ActionFailure("navigation_blocked", "Redirected to a blocked address");
    }
    try {
      // Redirects may cross provider boundaries; do not continue on an unreviewed destination.
      await this.checkCapability(request, final);
    } catch {
      await this.session.navigate(targetId, "about:blank").catch(() => {});
      throw new ActionFailure("navigation_blocked", "Redirected to a destination not authorized by CIMS");
    }
    if ((result.evidence.network.documentStatus ?? 0) >= 400) {
      throw new ActionFailure("navigation_failed",
        `HTTP ${result.evidence.network.documentStatus}`);
    }
    if (request.expect) {
      const met = await this.poll(request.timeoutMs ?? 5_000,
        () => this.holds(targetId, request.expect!, null, result));
      this.conclude(result, met, null, false);
    } else result.state = redactUrl(final) === redactUrl(url) ? "verified" : "completed";
  }

  private async wait(
    request: ActionRequest & { kind: "wait" }, result: ActionResult,
  ): Promise<void> {
    const met = await this.poll(request.timeoutMs ?? 5_000,
      () => this.holds(request.targetId, request.expect, null, result));
    if (!met) throw new ActionFailure("timeout", "Condition did not become true");
    result.state = "verified";
  }

  private async handleDialog(
    request: ActionRequest & { kind: "dialog" }, result: ActionResult,
  ): Promise<void> {
    const pending = this.dialogs.pending(this.sessions(request.targetId));
    if (!pending) throw new ActionFailure("element_not_found", "No dialog is open");
    result.evidence.jsDialog = pending.dialog;
    // Dismissing is always safe; accepting anything but an alert can commit something.
    result.consequential ||= request.accept && pending.dialog.type !== "alert";
    if (result.consequential) {
      const receipt = await this.authorize(
        request, originOf(await this.url(request.targetId)),
        JSON.stringify([pending.dialog.type, request.accept, pending.dialog.message]),
        `${request.accept ? "accept" : "dismiss"} ${pending.dialog.type} dialog: `
        + JSON.stringify(pending.dialog.message),
      );
      if (receipt) this.assertReceiptStillValid(receipt);
      await this.checkCapability(request);
    }
    this.commit(result);
    await this.cdp.send("Page.handleJavaScriptDialog",
      { accept: request.accept, promptText: request.promptText }, pending.sessionId);
    this.dialogs.closed(pending.sessionId);
    result.state = result.consequential ? "completed" : "verified";
  }

  private async tabs(request: ActionRequest, result: ActionResult): Promise<void> {
    if (request.kind === "new_tab") {
      if (request.url) {
        const problem = navigationProblem(request.url, this.options.allowPrivateHosts);
        if (problem) throw new ActionFailure(problem, "URL is not allowed by the navigation policy");
      }
      this.commit(result);
      result.newTargetId = await this.session.newTab();
      if (request.url) {
        await this.session.navigate(result.newTargetId, request.url, request.timeoutMs);
        const finalUrl = await this.url(result.newTargetId);
        if (navigationProblem(finalUrl, this.options.allowPrivateHosts)) {
          await this.session.closeTab(result.newTargetId);
          throw new ActionFailure("navigation_blocked", "Redirected to a blocked address");
        }
        try {
          await this.checkCapability(request, finalUrl);
        } catch {
          await this.session.closeTab(result.newTargetId).catch(() => {});
          throw new ActionFailure("navigation_blocked", "Redirected to a destination not authorized by CIMS");
        }
      }
      result.state = "verified";
      return;
    }
    this.targets.page(request.targetId); // throws for an unknown tab
    this.commit(result);
    if (request.kind === "switch_tab") {
      await this.session.activateTab(request.targetId);
      result.state = "completed";
      return;
    }
    await this.session.closeTab(request.targetId);
    const gone = await this.poll(request.timeoutMs ?? 5_000, async () =>
      !this.targets.pages().some((p) => p.targetId === request.targetId));
    result.state = gone ? "verified" : "uncertain";
  }

  // ---- helpers ------------------------------------------------------------------------------

  private async click(sessionId: string, point: { x: number; y: number }): Promise<void> {
    const at = { ...point, button: "left", clickCount: 1 };
    await this.cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", ...point }, sessionId);
    await this.cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", ...at }, sessionId);
    await this.cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", ...at }, sessionId);
  }

  private async key(sessionId: string, name: KeyName): Promise<void> {
    const [key, code, windowsVirtualKeyCode, text] = KEYS[name];
    const base = { key, code, windowsVirtualKeyCode };
    await this.cdp.send("Input.dispatchKeyEvent",
      { type: text ? "keyDown" : "rawKeyDown", text, ...base }, sessionId);
    await this.cdp.send("Input.dispatchKeyEvent", { type: "keyUp", ...base }, sessionId);
  }

  private async focus(found: Found, replace: boolean): Promise<void> {
    if (!(await call(this.cdp, found.sessionId, found.objectId, FOCUS, [replace]))) {
      throw new ActionFailure("not_interactable", "Element did not take focus");
    }
  }

  private async gather(
    targetId: string,
    result: ActionResult,
    since: {
      watch: MutationWatch; mark: number; pages: Set<string>; urlBefore: string; found: Found;
    },
  ): Promise<void> {
    const { found } = since;
    const e = result.evidence;
    const frame = this.targets.frames.get(found.element.frameId);
    e.newDocument = !frame || frame.generation !== found.element.generation;
    const family = this.sessions(targetId);
    e.jsDialog = this.dialogs.pending(family)?.dialog ?? null;
    e.newTabs = this.targets.pages().map((p) => p.targetId).filter((id) => !since.pages.has(id));
    e.network = networkSince(this.targets, since.mark, family);
    if (e.jsDialog) return; // the renderer is blocked
    const seen = await since.watch.stop();
    if (seen) [e.mutations, e.dialogsAdded] = [seen.mutations, seen.dialogs];
    e.urlChanged = (await this.url(targetId)) !== since.urlBefore;
  }

  private async holds(
    targetId: string, expect: Expectation, element: IRElement | null, result: ActionResult,
  ): Promise<boolean> {
    try {
      if (expect.type === "url") return (await this.url(targetId)).includes(expect.includes);
      if (expect.type === "element") {
        const ir = await this.capture(targetId, result);
        const present = ir.elements.some((e) => e.visible !== false && matches(e, expect.query));
        // Absence on a partial page proves nothing.
        if (!present && (ir.truncated || ir.reconciliation === "partial")) return false;
        return present === (expect.present ?? true);
      }
      if (expect.type === "state") {
        if (!element) return false;
        const checked = await this.context.reconcile(targetId, element.id);
        return !!checked.element && Object.entries(expect.states).every(
          ([key, value]) => checked.element!.states[key as keyof typeof expect.states] === value);
      }
      let present = false;
      for (const frame of this.targets.frames.list(this.sessions(targetId))) {
        const { result: found } = await this.cdp.send("Runtime.evaluate", {
          expression: `!!document.body && document.body.innerText.includes(${JSON.stringify(expect.includes)})`,
          contextId: frame.executionContextId,
          returnByValue: true,
        }, frame.sessionId);
        present ||= found.value === true;
      }
      return present === (expect.present ?? true);
    } catch {
      return false; // e.g. mid-navigation; the caller polls again
    }
  }

  private async poll(timeoutMs: number, check: () => Promise<boolean>): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (await check()) return true;
      if (Date.now() >= deadline) return false;
      await sleep(100);
    }
  }

  private async url(targetId: string): Promise<string> {
    const { targetInfo } = await this.cdp.send("Target.getTargetInfo", { targetId });
    return targetInfo.url;
  }

  private sessions(targetId: string): Set<string> {
    try {
      return new Set(this.targets.family(targetId).map((t) => t.sessionId));
    } catch {
      return new Set();
    }
  }

  private async release(targetId: string): Promise<void> {
    if (this.dialogs.pending(this.sessions(targetId))) return; // would block
    for (const sessionId of this.sessions(targetId)) {
      await this.cdp.send("Runtime.releaseObjectGroup", { objectGroup: GROUP }, sessionId)
        .catch(() => {});
    }
  }
}
