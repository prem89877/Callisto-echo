import { ActionEngine, type ActionOptions } from "../actions/engine.ts";
import type { CdpPayload } from "../cdp/connection.ts";
import { ContextEngine } from "../context/engine.ts";
import { emitAudit, type SecurityAuditEvent } from "../security.ts";
import { NeiaError, redactUrl } from "../errors.ts";
import { buildSnapshot, toWire } from "../perception/context.ts";
import { emptyInspection, inspectSession } from "../perception/inspect.ts";
import type { LifecycleState, NeiaSnapshotWire, PageSnapshot } from "../types.ts";
import { DownloadGuard } from "./downloads.ts";
import { ActionGate, type HandoffNotice } from "./handoff.ts";
import { LocalHandoff } from "./local-handoff.ts";
import { launch, type BrowserProcess, type LaunchOptions } from "./launcher.ts";
import { ProfileManager, type ProfileLease } from "./profile.ts";
import { TargetManager } from "./targets.ts";

export interface SessionOptions extends LaunchOptions {
  userId: string;
  profileId: string;
  profiles?: ProfileManager;
  /** Approval port and navigation policy for the action engine (Prompt 3). */
  actions?: ActionOptions;
  /** UI notices about a human handoff. Carries origin, path and title only. */
  onHandoff?: (notice: HandoffNotice) => void;
}

export class BrowserSession {
  state: LifecycleState = "idle";
  private browser?: BrowserProcess;
  private lease?: ProfileLease;
  private manager?: TargetManager;
  private engine?: ContextEngine;
  private actionEngine?: ActionEngine;
  private handoffPort?: LocalHandoff;
  private downloadGuard?: DownloadGuard;
  private auditId = "";
  private readonly options: SessionOptions;

  constructor(options: SessionOptions) {
    this.options = options;
  }

  get targets(): TargetManager {
    if (this.state !== "running" || !this.manager) {
      throw new NeiaError("CDP_CLOSED", `Browser is ${this.state}`);
    }
    return this.manager;
  }

  /** Context IR, deltas, reconciliation and visual evidence (Prompt 2). */
  get context(): ContextEngine {
    const targets = this.targets; // throws unless running
    this.engine ??= new ContextEngine(this.browser!.connection, targets);
    return this.engine;
  }

  /** Controlled browser actions with verification and recovery (Prompt 3). */
  get actions(): ActionEngine {
    void this.targets; // throws unless running
    return this.actionEngine!;
  }

  /** Human handoff in this local browser. */
  get handoff(): LocalHandoff {
    void this.targets; // throws unless running
    return this.handoffPort!;
  }

  async start(): Promise<void> {
    if (this.state !== "idle" && this.state !== "stopped" && this.state !== "crashed") {
      throw new NeiaError("LAUNCH_FAILED", `Cannot start while ${this.state}`);
    }
    this.state = "starting";
    // Never release a lease from an earlier run: another instance may own the lock now.
    this.browser = undefined;
    this.lease = undefined;
    this.manager = undefined;
    this.engine = undefined;
    this.actionEngine = undefined;
    this.handoffPort = undefined;
    this.downloadGuard = undefined;
    this.auditId = `session-${globalThis.crypto.randomUUID()}`;
    try {
      const profiles = this.options.profiles ?? new ProfileManager();
      this.lease = profiles.acquire(this.options.userId, this.options.profileId);
      this.record("allowed", "PROFILE_OPENED");
      const browser = await launch(this.lease.dir, this.options);
      this.browser = browser;
      this.record("allowed", "CDP_ATTACHED");
      this.manager = new TargetManager(browser.connection, (targetType) => {
        if (targetType === "page" || targetType === "iframe") {
          this.record("allowed", "CDP_TARGET_ATTACHED", { targetType });
        }
      });
      await this.manager.start();
      // Before "running": if Chrome rejects the deny policy, the session does not start.
      const audit = this.options.actions?.audit;
      const downloads = new DownloadGuard(browser.connection, audit);
      await downloads.enable();
      this.downloadGuard = downloads;
      this.state = "running";
      // Created now so that no browser dialog is missed.
      const gate = new ActionGate();
      const engine = new ActionEngine(
        this, browser.connection, this.manager, this.context,
        { ...this.options.actions, gate, downloads },
      );
      this.actionEngine = engine;
      this.handoffPort = new LocalHandoff({
        blocked: (id) => engine.blockedRequest(id), cdp: browser.connection, targets: this.manager,
        context: this.context, gate, audit, notify: this.options.onHandoff,
      });
      void browser.exited.then(() => {
        if (this.browser !== browser || this.state !== "running") return;
        this.state = "crashed";
        this.record("failed", "BROWSER_CRASHED");
        this.handoffPort?.stop();
        this.lease?.release();
      });
      this.record("allowed", "SESSION_STARTED");
    } catch (error) {
      const code = error instanceof NeiaError ? error.code : "INTERNAL";
      this.record(code === "PROFILE_LOCKED" || code === "PROFILE_UNSAFE" ? "blocked" : "failed",
        code === "PROFILE_LOCKED" || code === "PROFILE_UNSAFE" ? code : "SESSION_START_FAILED");
      await (this.browser as BrowserProcess | undefined)?.stop();
      (this.lease as ProfileLease | undefined)?.release();
      this.state = "stopped";
      throw error;
    }
  }

  async stop(): Promise<void> {
    if (this.state !== "running") return;
    this.state = "stopping";
    this.handoffPort?.stop();
    this.downloadGuard?.dispose();
    await this.browser?.stop();
    this.lease?.release();
    this.state = "stopped";
    this.record("allowed", "SESSION_STOPPED");
  }

  private record(
    outcome: SecurityAuditEvent["outcome"], reasonCode: string, details?: Record<string, string>,
  ): void {
    emitAudit(this.options.actions?.audit, "session", outcome, reasonCode, this.auditId,
      details ? { details } : {});
  }

  async newTab(url?: string): Promise<string> {
    const targets = this.targets;
    const { targetId } = await this.send("Target.createTarget", { url: "about:blank" });
    await targets.waitForPage(targetId);
    if (url) await this.navigate(targetId, url);
    return targetId;
  }

  async closeTab(targetId: string): Promise<void> {
    await this.send("Target.closeTarget", { targetId });
    this.engine?.forget(targetId);
  }

  async activateTab(targetId: string): Promise<void> {
    await this.send("Target.activateTarget", { targetId });
  }

  async setWindowBounds(
    targetId: string,
    bounds: { left?: number; top?: number; width?: number; height?: number },
  ): Promise<void> {
    const { windowId } = await this.send("Browser.getWindowForTarget", { targetId });
    await this.send("Browser.setWindowBounds", { windowId, bounds });
  }

  async navigate(targetId: string, url: string, timeoutMs = 30_000): Promise<void> {
    if (!/^(https?:\/\/|about:blank$)/i.test(url)) {
      throw new NeiaError("NAVIGATION_FAILED", "Only http(s) and about:blank are allowed");
    }
    const { sessionId } = this.targets.page(targetId);
    const loaded = new Set<string>();
    let notify = () => {};
    const off = this.browser!.connection.on("Page.lifecycleEvent", (p, from) => {
      if (from === sessionId && p.name === "load") {
        loaded.add(p.loaderId);
        notify();
      }
    });
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const result = await this.send("Page.navigate", { url }, sessionId);
      if (result.errorText) throw new NeiaError("NAVIGATION_FAILED", result.errorText);
      if (!result.loaderId) return; // same-document navigation
      await new Promise<void>((done, fail) => {
        notify = () => {
          if (loaded.has(result.loaderId)) done();
        };
        timer = setTimeout(
          () => fail(new NeiaError("NAVIGATION_FAILED", `Load timeout: ${redactUrl(url)}`)),
          timeoutMs,
        );
        notify();
      });
    } finally {
      clearTimeout(timer);
      off();
    }
  }

  /** Snapshot of one tab including out-of-process iframes. */
  async inspect(targetId: string): Promise<{ snapshot: PageSnapshot; wire: NeiaSnapshotWire }> {
    const inspection = emptyInspection();
    const [page, ...frames] = this.targets.family(targetId);
    await page.ready;
    await inspectSession(this.browser!.connection, page.sessionId, targetId, inspection);
    for (const frame of frames) {
      try {
        await frame.ready;
        await inspectSession(this.browser!.connection, frame.sessionId, frame.targetId, inspection);
      } catch {
        inspection.limitations.push(`Out-of-process frame ${frame.targetId} was not inspectable`);
      }
    }
    for (const target of [page, ...frames]) {
      if (target.injection === "failed") {
        inspection.limitations.push(`Hook injection failed for target ${target.targetId}`);
      }
    }
    const { targetInfo } = await this.send("Target.getTargetInfo", { targetId });
    const sourceId = `neia:${targetId}:${Date.now()}`;
    const snapshot = buildSnapshot(sourceId, targetInfo.url, inspection);
    return { snapshot, wire: toWire(snapshot, inspection.segments) };
  }

  /** Site logout: removes this origin's cookies and storage from the dedicated profile. */
  async clearSite(targetId: string, origin: string): Promise<void> {
    const { sessionId } = this.targets.page(targetId);
    await this.send("Storage.clearDataForOrigin", { origin, storageTypes: "all" }, sessionId);
  }

  private send(method: string, params: object, sessionId?: string): Promise<CdpPayload> {
    if (this.state !== "running") throw new NeiaError("CDP_CLOSED", `Browser is ${this.state}`);
    return this.browser!.connection.send(method, params, sessionId);
  }
}
