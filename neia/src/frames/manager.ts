/**
 * Frame identity and lifecycle across same-process frames and OOPIFs. Keyed by CDP frameId,
 * which survives navigation and process swaps; the session that owns a frame may change.
 */
import type { CdpConnection, CdpPayload } from "../cdp/connection.ts";
import { redactUrl } from "../errors.ts";
import type { HookStatus } from "../types.ts";

export type FrameLifecycle = "attached" | "loading" | "ready" | "swapping";
export type InjectionStatus =
  | "pre_script_verified" // registered before the document ran, and the hook was read back
  | "registered_unverified" // registered before the document, not yet checked
  | "after_load" // the document existed before registration: never pre-script
  | "tampered"
  | "failed";
export type InspectionCapability = "full" | "cdp_only" | "unavailable";
export type InspectionStatus = "not_inspected" | "ok" | "failed";

export interface FrameIdentity {
  frameId: string;
  parentFrameId: string | null;
  url: string;
  targetId: string;
  /** Internal routing only; never serialized into the IR. */
  sessionId: string;
  /** Main-world context. Internal; undefined between documents. */
  executionContextId?: number;
  /** Bumped on every new document. References from older generations are invalid. */
  generation: number;
  lifecycle: FrameLifecycle;
  isOopif: boolean;
  injection: InjectionStatus;
  capability: InspectionCapability;
  inspection: InspectionStatus;
}

export interface SessionInfo {
  sessionId: string;
  targetId: string;
  type: string;
  /** False for a target that was already running when NEIA attached. */
  waitingForDebugger: boolean;
}

interface SessionState extends SessionInfo {
  registered?: boolean;
}

interface Frame extends FrameIdentity {
  loaderId?: string;
  /** Set when this document predates hook registration. */
  predatesHook: boolean;
  hook?: HookStatus;
}

export class FrameManager {
  private readonly frames = new Map<string, Frame>();
  private readonly sessions = new Map<string, SessionState>();
  /** Survives removal so a re-used frameId never repeats a generation. */
  private readonly generations = new Map<string, number>();

  constructor(cdp: CdpConnection) {
    const on = (method: string, handler: (p: CdpPayload, sessionId: string) => void) =>
      cdp.on(method, (p, sessionId = "") => handler(p, sessionId));
    on("Page.frameAttached", (p, s) => void this.upsert(p.frameId, s, p.parentFrameId));
    on("Page.frameNavigated", (p, s) => this.navigated(p.frame, s));
    on("Page.navigatedWithinDocument", (p) => {
      const frame = this.frames.get(p.frameId);
      if (frame) frame.url = redactUrl(p.url);
    });
    on("Page.frameStartedLoading", (p) => this.setLifecycle(p.frameId, "loading"));
    on("Page.frameStoppedLoading", (p) => this.setLifecycle(p.frameId, "ready"));
    on("Page.frameDetached", (p, s) => {
      const frame = this.frames.get(p.frameId);
      if (!frame) return;
      // "swap" means the frame moved to another process, not that it went away.
      if (p.reason === "swap") {
        if (frame.sessionId === s) frame.lifecycle = "swapping";
      } else this.remove(p.frameId);
    });
    on("Runtime.executionContextCreated", (p, s) => {
      const { id, auxData } = p.context;
      const frame = auxData?.isDefault ? this.frames.get(auxData.frameId) : undefined;
      if (frame && frame.sessionId === s) frame.executionContextId = id;
    });
    on("Runtime.executionContextDestroyed", (p, s) => this.dropContext(s, p.executionContextId));
    on("Runtime.executionContextsCleared", (_p, s) => this.dropContext(s));
  }

  sessionAttached(info: SessionInfo): void {
    this.sessions.set(info.sessionId, { ...info });
  }

  /** Result of Page.addScriptToEvaluateOnNewDocument for a session. */
  registered(sessionId: string, ok: boolean): void {
    const session = this.sessions.get(sessionId);
    if (session) session.registered = ok;
  }

  /** Records documents that existed before the event stream started (Page.getFrameTree). */
  seed(sessionId: string, tree: CdpPayload, parentFrameId?: string): void {
    const session = this.sessions.get(sessionId);
    if (!session) return;
    const { frame: data, childFrames = [] } = tree;
    const known = this.frames.get(data.id);
    const frame = this.upsert(data.id, sessionId, data.parentId ?? parentFrameId);
    if (frame.loaderId === undefined) {
      frame.loaderId = data.loaderId;
      frame.url = redactUrl(data.url ?? "");
      frame.predatesHook = !session.waitingForDebugger;
      if (!known || known.lifecycle === "attached") frame.lifecycle = "ready";
    }
    for (const child of childFrames) this.seed(sessionId, child, data.id);
  }

  sessionDetached(sessionId: string): void {
    this.sessions.delete(sessionId);
    // Frames already re-owned by another session (process swap) are kept.
    for (const frame of [...this.frames.values()]) {
      if (frame.sessionId === sessionId) this.remove(frame.frameId);
    }
  }

  setParent(frameId: string, parentFrameId: string): void {
    const frame = this.frames.get(frameId);
    if (frame && frameId !== parentFrameId) frame.parentFrameId = parentFrameId;
  }

  verifyHook(frameId: string, status: HookStatus): void {
    const frame = this.frames.get(frameId);
    if (frame) frame.hook = status;
  }

  setInspection(frameId: string, status: InspectionStatus): void {
    const frame = this.frames.get(frameId);
    if (frame) frame.inspection = status;
  }

  get(frameId: string): FrameIdentity | undefined {
    const frame = this.frames.get(frameId);
    return frame && this.identity(frame);
  }

  /** Frames owned by the given sessions (one tab and its OOPIFs). */
  list(sessionIds: ReadonlySet<string>): FrameIdentity[] {
    return [...this.frames.values()]
      .filter((f) => sessionIds.has(f.sessionId))
      .map((f) => this.identity(f));
  }

  private identity(frame: Frame): FrameIdentity {
    const session = this.sessions.get(frame.sessionId);
    let injection: InjectionStatus = "registered_unverified";
    if (session?.registered === false) injection = "failed";
    else if (frame.hook === "tampered") injection = "tampered";
    else if (frame.predatesHook || frame.hook === "late") injection = "after_load";
    else if (frame.hook === "installed" && session?.registered) injection = "pre_script_verified";
    const capability: InspectionCapability =
      !session || frame.lifecycle === "swapping" || frame.inspection === "failed"
        ? "unavailable"
        : frame.hook === "installed" && injection === "pre_script_verified"
          ? "full"
          : "cdp_only";
    const { loaderId: _loader, predatesHook: _predates, hook: _hook, ...identity } = frame;
    return { ...identity, injection, capability };
  }

  private upsert(frameId: string, sessionId: string, parentFrameId?: string): Frame {
    const session = this.sessions.get(sessionId);
    let frame = this.frames.get(frameId);
    if (!frame) {
      frame = {
        frameId,
        parentFrameId: parentFrameId ?? null,
        url: "",
        targetId: session?.targetId ?? "",
        sessionId,
        generation: this.generations.get(frameId) ?? 0,
        lifecycle: "attached",
        isOopif: session?.type === "iframe",
        injection: "registered_unverified",
        capability: "cdp_only",
        inspection: "not_inspected",
        predatesHook: false,
      };
      this.frames.set(frameId, frame);
      return frame;
    }
    if (parentFrameId) frame.parentFrameId = parentFrameId;
    // A child session takes ownership from the parent; a late parent event must not take it back
    // unless the frame has swapped out again (handled by navigated()).
    if (session?.type === "iframe" && frame.sessionId !== sessionId) this.own(frame, session);
    return frame;
  }

  private own(frame: Frame, session: SessionState): void {
    frame.sessionId = session.sessionId;
    frame.targetId = session.targetId;
    frame.isOopif = session.type === "iframe";
    frame.executionContextId = undefined;
    if (frame.lifecycle === "swapping") frame.lifecycle = "attached";
  }

  private navigated(data: CdpPayload, sessionId: string): void {
    const session = this.sessions.get(sessionId);
    const frame = this.upsert(data.id, sessionId, data.parentId);
    if (session && frame.sessionId !== sessionId) this.own(frame, session);
    frame.url = redactUrl(data.url ?? "");
    if (frame.loaderId === data.loaderId) return;
    frame.loaderId = data.loaderId;
    frame.generation += 1;
    this.generations.set(frame.frameId, frame.generation);
    frame.predatesHook = false;
    frame.hook = undefined;
    frame.inspection = "not_inspected";
  }

  private setLifecycle(frameId: string, lifecycle: FrameLifecycle): void {
    const frame = this.frames.get(frameId);
    if (frame) frame.lifecycle = lifecycle;
  }

  private dropContext(sessionId: string, contextId?: number): void {
    for (const frame of this.frames.values()) {
      if (frame.sessionId !== sessionId) continue;
      if (contextId === undefined || frame.executionContextId === contextId) {
        frame.executionContextId = undefined;
      }
    }
  }

  private remove(frameId: string): void {
    const frame = this.frames.get(frameId);
    if (!frame) return;
    this.generations.set(frameId, frame.generation + 1);
    this.frames.delete(frameId);
    for (const child of [...this.frames.values()]) {
      if (child.parentFrameId === frameId) this.remove(child.frameId);
    }
  }
}
