import type { CdpConnection, CdpPayload } from "../cdp/connection.ts";
import { NeiaError, redactPath } from "../errors.ts";
import { FrameManager } from "../frames/manager.ts";
import { BOOTSTRAP_SOURCE } from "../shadow/bootstrap.ts";
import type { NetworkObservation } from "../types.ts";

export interface TargetRecord {
  targetId: string;
  sessionId: string;
  type: string;
  parentSessionId?: string;
  /** "failed" means closed roots in this target rely on CDP inspection only. */
  injection: "installed" | "failed" | "not_applicable";
  ready: Promise<void>;
  /** True only if the target was paused when the hook was registered. */
  preScript: boolean;
}

const AUTO_ATTACH = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };

/** Tracks tabs, OOPIFs and workers; injects the hook before each new target runs. */
export class TargetManager {
  readonly network: NetworkObservation[] = [];
  readonly frames: FrameManager;
  /** Sequence number of the newest network observation. */
  networkMark = 0;
  private readonly targets = new Map<string, TargetRecord>(); // by sessionId
  private readonly cdp: CdpConnection;

  private readonly onAttach?: (targetType: string) => void;

  constructor(cdp: CdpConnection, onAttach?: (targetType: string) => void) {
    this.cdp = cdp;
    this.onAttach = onAttach;
    this.frames = new FrameManager(cdp); // subscribes before any target is attached
  }

  async start(): Promise<void> {
    this.cdp.on("Target.attachedToTarget", (p, parent) => this.attached(p, parent));
    this.cdp.on("Target.detachedFromTarget", (p) => {
      this.targets.delete(p.sessionId);
      this.frames.sessionDetached(p.sessionId);
    });
    this.observeNetwork();
    await this.cdp.send("Target.setAutoAttach", AUTO_ATTACH);
    await Promise.all([...this.targets.values()].map((t) => t.ready));
  }

  pages(): TargetRecord[] {
    return [...this.targets.values()].filter((t) => t.type === "page");
  }

  page(targetId: string): TargetRecord {
    const found = this.pages().find((t) => t.targetId === targetId);
    if (!found) throw new NeiaError("TARGET_NOT_FOUND", `No page target ${targetId}`);
    return found;
  }

  /** The page session followed by its out-of-process iframe sessions (any depth). */
  family(targetId: string): TargetRecord[] {
    const family = [this.page(targetId)];
    for (let i = 0; i < family.length; i++) {
      for (const t of this.targets.values()) {
        if (t.type === "iframe" && t.parentSessionId === family[i].sessionId) family.push(t);
      }
    }
    return family;
  }

  async waitForPage(targetId: string, timeoutMs = 10_000): Promise<TargetRecord> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const found = this.pages().find((t) => t.targetId === targetId);
      if (found) {
        await found.ready;
        return found;
      }
      await new Promise((done) => setTimeout(done, 20));
    }
    throw new NeiaError("TARGET_NOT_FOUND", `Target ${targetId} never attached`);
  }

  private attached(params: CdpPayload, parentSessionId?: string): void {
    const { sessionId, targetInfo } = params;
    const record: TargetRecord = {
      targetId: targetInfo.targetId,
      sessionId,
      type: targetInfo.type,
      parentSessionId,
      injection: "not_applicable",
      ready: Promise.resolve(),
      preScript: false,
    };
    const waitingForDebugger = params.waitingForDebugger === true;
    this.targets.set(sessionId, record);
    this.frames.sessionAttached({
      sessionId,
      targetId: record.targetId,
      type: record.type,
      waitingForDebugger,
    });
    record.ready = this.prepare(record, waitingForDebugger);
    this.onAttach?.(record.type);
  }

  private async prepare(record: TargetRecord, waitingForDebugger: boolean): Promise<void> {
    const send = (method: string, args: object = {}) =>
      this.cdp.send(method, args, record.sessionId);
    const isDocument = record.type === "page" || record.type === "iframe";
    // Queue everything before resuming: some replies only arrive after the target runs.
    const setup = isDocument
      ? [
          send("Page.enable"),
          send("Page.addScriptToEvaluateOnNewDocument", {
            source: BOOTSTRAP_SOURCE,
            runImmediately: true,
          }),
          send("Page.setLifecycleEventsEnabled", { enabled: true }),
          send("Network.enable"),
          send("Target.setAutoAttach", AUTO_ATTACH),
          send("Runtime.enable"), // execution-context lifecycle
        ]
      : [];
    const resume = send("Runtime.runIfWaitingForDebugger").catch(() => {});
    const results = await Promise.allSettled(setup);
    await resume;
    if (isDocument) {
      const installed = results[1].status === "fulfilled";
      record.injection = installed ? "installed" : "failed";
      record.preScript = installed && waitingForDebugger;
      this.frames.registered(record.sessionId, installed);
      // Events do not replay documents that already existed, so read them once.
      await send("Page.getFrameTree")
        .then((r) => this.frames.seed(record.sessionId, r.frameTree))
        .catch(() => {});
    }
  }

  private observeNetwork(): void {
    const push = (entry: Omit<NetworkObservation, "seq">) => {
      this.network.push({ ...entry, seq: ++this.networkMark });
      if (this.network.length > 500) this.network.shift();
    };
    // Metadata only: no headers, cookies or bodies are retained.
    this.cdp.on("Network.requestWillBeSent", (p, s = "") =>
      push({ sessionId: s, kind: "request", requestId: p.requestId,
        url: redactPath(p.request.url), method: p.request.method, resourceType: p.type }),
    );
    this.cdp.on("Network.responseReceived", (p, s = "") =>
      push({ sessionId: s, kind: "response", requestId: p.requestId,
        url: redactPath(p.response.url), status: p.response.status, resourceType: p.type }),
    );
    this.cdp.on("Network.loadingFailed", (p, s = "") =>
      push({ sessionId: s, kind: "failed", requestId: p.requestId, url: "", error: p.errorText }),
    );
  }
}
