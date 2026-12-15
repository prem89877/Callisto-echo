/** Browser-backed handoff for one session: binds HandoffController to the live tab. */
import type { BlockedRequest } from "../actions/engine.ts";
import { resolveQuery } from "../actions/resolve.ts";
import type { CdpConnection } from "../cdp/connection.ts";
import type { ContextEngine } from "../context/engine.ts";
import { SecurityBoundaryError, type AuditSink, type HandoffState, type HumanStep } from "../security.ts";
import { inspectFamily } from "./challenge.ts";
import { HandoffController, type ActionGate, type HandoffNotice } from "./handoff.ts";
import type { TargetManager } from "./targets.ts";

export interface LocalHandoffOptions {
  blocked(requestId: string): BlockedRequest | undefined;
  cdp: CdpConnection;
  targets: TargetManager;
  context: ContextEngine;
  gate: ActionGate;
  audit?: AuditSink;
  notify?: (notice: HandoffNotice) => void;
  timeoutMs?: number;
}

export class LocalHandoff {
  private readonly controller: HandoffController;
  private readonly o: LocalHandoffOptions;
  private current?: BlockedRequest;
  /** True once the page was re-captured after the human step: the target must resolve then. */
  private captured = false;
  private busy = false;

  constructor(options: LocalHandoffOptions) {
    this.o = options;
    this.controller = new HandoffController({
      gate: options.gate, audit: options.audit, notify: options.notify, timeoutMs: options.timeoutMs,
      page: {
        inspect: async () => {
          const { targetId } = this.request();
          const main = options.targets.page(targetId).sessionId;
          return inspectFamily(options.cdp,
            [main, ...options.targets.family(targetId).map((t) => t.sessionId).filter((s) => s !== main)]);
        },
        capture: async () => {
          await options.context.capture(this.request().targetId);
          this.captured = true;
        },
        intent: async () => {
          const held = this.request();
          const { targetInfo } = await options.cdp.send("Target.getTargetInfo", { targetId: held.targetId });
          if (new URL(targetInfo.url).origin !== held.origin) return null;
          if (this.captured && held.query) {
            try {
              resolveQuery((await options.context.capture(held.targetId)).ir, held.query);
            } catch {
              return null;
            }
          }
          return { origin: held.origin, identity: JSON.stringify([held.kind, held.query ?? null]) };
        },
      },
    });
  }

  get state(): HandoffState { return this.controller.state; }

  async begin(step: HumanStep, requestId: string): Promise<void> {
    // Checked before `current` changes, so a second begin cannot retarget a running handoff.
    if (this.busy || this.state === "waiting_for_human" || this.state === "paused"
      || this.state === "verifying") throw new SecurityBoundaryError("HANDOFF_ALREADY_ACTIVE");
    const held = this.o.blocked(requestId);
    if (!held) throw new SecurityBoundaryError("HANDOFF_UNKNOWN_REQUEST");
    this.busy = true;
    try {
      this.current = held;
      this.captured = false;
      await this.controller.begin(step, requestId);
    } finally {
      this.busy = false;
    }
  }

  complete(): Promise<void> {
    this.captured = false;
    return this.controller.complete();
  }

  stop(): void { this.controller.stop(); }

  private request(): BlockedRequest {
    if (!this.current) throw new SecurityBoundaryError("HANDOFF_INTENT_MISSING");
    return this.current;
  }
}
