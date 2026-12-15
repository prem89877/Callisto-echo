/**
 * Local-browser human handoff. The user acts in Chrome itself. No method here accepts
 * an OTP, password, PIN or any other user-entered value.
 */
import {
  emitAudit, LocalBrowserHandoff, redactSensitive, SecurityBoundaryError,
  type AuditSink, type HandoffState, type HumanHandoffPort, type HumanStep,
} from "../security.ts";
import { detectChallenges, type InspectionOutcome } from "./challenge.ts";

/** Engines call assertOpen() before every dispatch. */
export class ActionGate {
  private closed = false;
  /** Bumped on every close, so work started before a handoff can be voided after it. */
  epoch = 0;
  close(): void { this.closed = true; this.epoch += 1; }
  /** Pass the step only when it was verified from the page; it is then recorded. */
  open(verified?: HumanStep): void {
    this.closed = false;
    if (verified) this.history.push({ n: ++this.counter, step: verified });
  }
  private counter = 0;
  private readonly history: { n: number; step: HumanStep }[] = [];
  /** Position in the log of verified human steps. */
  mark(): number { return this.counter; }
  /** True when every step was verified (by a completed handoff) after `after`. */
  verifiedSince(after: number, steps: readonly HumanStep[]): boolean {
    return steps.length > 0 && steps.every((step) => this.history.some((h) => h.n > after && h.step === step));
  }
  get isClosed(): boolean { return this.closed; }
  assertOpen(): void { if (this.closed) throw new SecurityBoundaryError("HANDOFF_ACTIVE"); }
}

export interface Intent { origin: string; identity: string; }

export interface HandoffPage {
  inspect(): Promise<InspectionOutcome>;
  /** Identity of the originally intended target, or null when it cannot be found. */
  intent(correlationId: string): Promise<Intent | null>;
  capture(): Promise<void>;
  /** Required for manual_review/other; without it those steps never verify. */
  expectedState?(step: HumanStep): Promise<boolean>;
}

export interface HandoffNotice {
  type: "handoff.begin" | "handoff.state" | "handoff.complete";
  correlationId: string;
  step: HumanStep;
  state: HandoffState;
  page?: { origin: string; title: string; url: string };
}

export interface HandoffOptions {
  page: HandoffPage;
  gate: ActionGate;
  audit?: AuditSink;
  notify?: (notice: HandoffNotice) => void;
  timeoutMs?: number;
}

export function safePageState(url: string, title: string): { origin: string; title: string; url: string } {
  const safeTitle = redactSensitive(title) as string;
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("opaque");
    return { origin: u.origin, title: safeTitle, url: redactSensitive(u.origin + u.pathname) as string };
  } catch {
    return { origin: "null", title: safeTitle, url: "" };
  }
}

interface Active { id: string; step: HumanStep; machine: LocalBrowserHandoff; live: boolean; timer?: ReturnType<typeof setTimeout>; }

export class HandoffController {
  private readonly o: HandoffOptions;
  private active?: Active;
  private stopped = false;
  /** Intent from the FIRST begin of a request, so a retry cannot adopt a changed page. */
  private readonly intents = new Map<string, Intent>();

  constructor(options: HandoffOptions) { this.o = options; }

  get state(): HandoffState { return this.active?.machine.state ?? "idle"; }

  async begin(step: HumanStep, correlationId: string): Promise<void> {
    if (this.stopped) throw new SecurityBoundaryError("HANDOFF_SESSION_STOPPED");
    if (this.active?.live) throw new SecurityBoundaryError("HANDOFF_ALREADY_ACTIVE");
    const entry = { id: correlationId, step, live: true } as Active;
    let shown: { origin: string; title: string; url: string } | undefined;
    entry.machine = new LocalBrowserHandoff(this.port(entry, (p) => { shown = p; }), this.o.audit);
    this.active = entry;
    entry.timer = setTimeout(() => this.expire(entry), this.o.timeoutMs ?? 300_000);
    try {
      await entry.machine.begin(step, correlationId);
    } catch (error) {
      this.retire(entry);
      throw error;
    }
    // Stop or timeout may have happened while begin was still running.
    if (!entry.live) throw new SecurityBoundaryError("HANDOFF_CANCELLED");
    this.emit("handoff.begin", entry, shown);
  }

  /** Takes no arguments on purpose: completion is judged from the page only. */
  async complete(): Promise<void> {
    const entry = this.active;
    if (!entry?.live) throw new SecurityBoundaryError("HANDOFF_NOT_WAITING");
    try {
      await entry.machine.complete();
      this.intents.delete(entry.id);
    } catch (error) {
      if (error instanceof SecurityBoundaryError && error.code === "HANDOFF_NOT_WAITING") throw error;
      this.retire(entry);
      this.emit("handoff.state", entry);
      throw error;
    }
    this.retire(entry);
    this.emit("handoff.complete", entry);
  }

  /** Session stop: the pending request is denied and the gate stays closed. */
  stop(): void {
    this.stopped = true;
    this.intents.clear();
    if (this.active?.live) {
      this.active.machine.state = "failed";
      this.retire(this.active);
      emitAudit(this.o.audit, "handoff", "failed", "HANDOFF_SESSION_STOPPED", this.active.id);
      this.emit("handoff.state", this.active);
    }
    this.o.gate.close();
  }

  private expire(entry: Active): void {
    if (!entry.live) return;
    entry.machine.state = "failed";
    this.retire(entry);
    this.intents.delete(entry.id);
    emitAudit(this.o.audit, "handoff", "failed", "HANDOFF_TIMEOUT", entry.id);
    this.emit("handoff.state", entry);
  }

  private retire(entry: Active): void {
    entry.live = false;
    clearTimeout(entry.timer);
  }

  private emit(type: HandoffNotice["type"], e: Active, page?: HandoffNotice["page"]): void {
    try {
      this.o.notify?.({ type, correlationId: e.id, step: e.step, state: e.machine.state, ...(page ? { page } : {}) });
    } catch { /* a UI listener cannot change the handoff */ }
  }

  private async signals() {
    const outcome = await this.o.page.inspect();
    if (outcome.status !== "ok") throw new SecurityBoundaryError("HANDOFF_INSPECTION_FAILED");
    return outcome.signals;
  }

  private port(entry: Active, shown: (p: { origin: string; title: string; url: string }) => void): HumanHandoffPort {
    const { gate, page } = this.o;
    const alive = () => { if (!entry.live) throw new SecurityBoundaryError("HANDOFF_CANCELLED"); };
    return {
      pause: async () => {
        gate.close();
        if (!this.intents.has(entry.id)) {
          const intent = await page.intent(entry.id);
          if (!intent) throw new SecurityBoundaryError("HANDOFF_INTENT_MISSING");
          this.intents.set(entry.id, { ...intent });
        }
      },
      presentState: async () => {
        const s = await this.signals();
        const safe = safePageState(s.url, s.title);
        shown(safe);
        return safe;
      },
      verify: async (step) => {
        const found = detectChallenges(await this.signals());
        const has = (...k: string[]) => found.some((f) => k.includes(f));
        if (has("captcha", "anti_bot")) return false;
        if (step === "captcha") return true;
        if (step === "otp") return !has("otp");
        if (step === "authentication") return !has("otp", "authentication");
        return (await page.expectedState?.(step)) === true;
      },
      reinspect: () => page.capture(),
      revalidateIntent: async () => {
        const before = this.intents.get(entry.id);
        const now = await page.intent(entry.id);
        return !!before && !!now && now.origin === before.origin && now.identity === before.identity;
      },
      resume: async () => { alive(); gate.open(entry.step); },
    };
  }
}
