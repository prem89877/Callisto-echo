/** Event, mutation and network observation around one action. */
import type { CdpConnection } from "../cdp/connection.ts";
import type { TargetManager } from "../infra/targets.ts";
import type { NetworkObservation } from "../types.ts";
import { call, OBSERVE } from "./probe.ts";
import type { NetworkSummary } from "./types.ts";

export interface JsDialog {
  type: string;
  /** Untrusted page text, truncated. */
  message: string;
}

/** JavaScript dialogs block the renderer, so they are tracked from the start of the session. */
export class DialogMonitor {
  private readonly open = new Map<string, JsDialog>();
  private readonly waiters = new Set<(sessionId: string) => void>();

  constructor(cdp: CdpConnection) {
    cdp.on("Page.javascriptDialogOpening", (p, s = "") => {
      this.open.set(s, { type: p.type, message: String(p.message ?? "").slice(0, 200) });
      for (const waiter of this.waiters) waiter(s);
    });
    cdp.on("Page.javascriptDialogClosed", (_p, s = "") => void this.open.delete(s));
    cdp.on("Target.detachedFromTarget", (p) => void this.open.delete(p.sessionId));
  }

  pending(sessionIds: ReadonlySet<string>): { sessionId: string; dialog: JsDialog } | null {
    for (const [sessionId, dialog] of this.open) {
      if (sessionIds.has(sessionId)) return { sessionId, dialog };
    }
    return null;
  }

  closed(sessionId: string): void {
    this.open.delete(sessionId);
  }

  /** Runs `work`, returning early if it raises a dialog that would block it. */
  async race(work: () => Promise<unknown>, sessionIds: ReadonlySet<string>): Promise<void> {
    let waiter: (sessionId: string) => void = () => {};
    const dialog = new Promise<void>((done) => {
      waiter = (s) => sessionIds.has(s) && done();
      this.waiters.add(waiter);
    });
    const running = work();
    running.catch(() => {}); // may settle only after the dialog is handled
    try {
      await Promise.race([running, dialog]);
    } finally {
      this.waiters.delete(waiter);
    }
  }
}

export interface MutationWatch {
  /** Null when the document was replaced, taking the observer with it. */
  stop(): Promise<{ mutations: number; dialogs: number } | null>;
}

export async function watchMutations(
  cdp: CdpConnection, sessionId: string, objectId: string,
): Promise<MutationWatch> {
  const handle = await call(cdp, sessionId, objectId, OBSERVE, [], false) as string;
  return {
    stop: () => call(cdp, sessionId, handle, "function () { return this.stop(); }")
      .catch(() => null),
  };
}

const RELEVANT = new Set(["Document", "XHR", "Fetch"]);

/** Network activity is supporting evidence only; it never proves business success. */
export function summarizeNetwork(entries: NetworkObservation[]): NetworkSummary {
  const relevant = new Set(
    entries.filter((e) => e.kind === "request" && RELEVANT.has(e.resourceType ?? ""))
      .map((e) => e.requestId),
  );
  const responses = entries.filter((e) => e.kind === "response" && relevant.has(e.requestId));
  return {
    requests: relevant.size,
    documentStatus: responses.findLast((e) => e.resourceType === "Document")?.status ?? null,
    failed: entries.filter((e) => e.kind === "failed" && relevant.has(e.requestId)).length,
    errorResponses: responses.filter((e) => (e.status ?? 0) >= 400).length,
  };
}

export function networkSince(targets: TargetManager, mark: number, sessionIds: ReadonlySet<string>) {
  return summarizeNetwork(
    targets.network.filter((e) => e.seq > mark && sessionIds.has(e.sessionId)),
  );
}
