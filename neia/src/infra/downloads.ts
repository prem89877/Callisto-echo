/** Default-deny downloads. There is deliberately no allow path in this module. */
import type { CdpPayload } from "../cdp/connection.ts";
import { auditEvent, type AuditSink } from "../security.ts";

export interface DownloadCdp {
  send(method: string, params?: Record<string, unknown>, sessionId?: string): Promise<CdpPayload>;
  /** Returns an unsubscribe function. */
  on(method: string, listener: (params: CdpPayload) => void): () => void;
}

export interface BlockedDownload { code: "download_blocked"; origin: string; }

export class DownloadGuard {
  readonly blocked: BlockedDownload[] = [];
  private readonly cdp: DownloadCdp;
  private readonly audit?: AuditSink;
  private readonly seen = new Set<string>();
  private off: (() => void)[] = [];

  constructor(cdp: DownloadCdp, audit?: AuditSink) { this.cdp = cdp; this.audit = audit; }

  /** Rejects if Chrome does not accept the deny policy: the caller must not start the session. */
  async enable(browserContextId?: string): Promise<void> {
    this.dispose();
    this.off = ["Browser.downloadWillBegin", "Page.downloadWillBegin"]
      .map((m) => this.cdp.on(m, (p) => this.onDownload(p)));
    try {
      await this.cdp.send("Browser.setDownloadBehavior",
        { behavior: "deny", eventsEnabled: true, ...(browserContextId ? { browserContextId } : {}) });
    } catch (error) {
      this.dispose();
      throw error;
    }
  }

  /** Take before dispatching an action; pass to blockedSince afterwards. */
  mark(): number { return this.blocked.length; }
  blockedSince(mark: number): BlockedDownload[] { return this.blocked.slice(mark); }

  dispose(): void { this.off.forEach((f) => f()); this.off = []; }

  private onDownload(params: CdpPayload): void {
    const guid = typeof params?.guid === "string" ? params.guid : "";
    if (guid && this.seen.has(guid)) return;
    if (guid) this.seen.add(guid);
    let origin = "null";
    try { origin = new URL(params.url).origin; } catch { /* opaque */ }
    this.blocked.push({ code: "download_blocked", origin });
    if (guid) void this.cdp.send("Browser.cancelDownload", { guid }).catch(() => {});
    // File name and full URL are not recorded.
    void this.audit?.write(auditEvent("policy_block", "blocked", "DOWNLOAD_BLOCKED", guid || "download",
      origin === "null" ? {} : { origin })).catch(() => {});
  }
}
