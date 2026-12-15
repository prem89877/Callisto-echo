/** Stateful facade: revisions, deltas, targeted selection, reconciliation and visual evidence. */
import type { CdpConnection } from "../cdp/connection.ts";
import { NeiaError } from "../errors.ts";
import type { TargetManager } from "../infra/targets.ts";
import type { NeiaSnapshotWire } from "../types.ts";
import { diffContext } from "./diff.ts";
import { extractContext } from "./extract.ts";
import type { ContextDelta, ContextIR, IRElement } from "./ir.ts";
import { wireText, type TextSegment } from "./provenance.ts";
import { reconcileElement, type Reconciliation } from "./reconcile.ts";
import { selectContext } from "./select.ts";
import { captureElement, type VisualResult } from "./visual.ts";

export interface ContextResult {
  /** Full current IR, kept on the TypeScript side. */
  ir: ContextIR;
  /** Changes since the previous capture of this tab; null on the first one. */
  delta: ContextDelta | null;
  /** For Python. Both content fields are UNTRUSTED and must pass AISL first. */
  wire: NeiaSnapshotWire;
  ambiguous: boolean;
}

const NAME_KIND = {
  ax: "accessibility", attribute: "dom_attribute", associated_label: "visible_text",
  text: "visible_text", none: "visible_text",
} as const;

export function elementSegments(elements: IRElement[]): TextSegment[] {
  return elements.flatMap((e) => [
    ...(e.name ? [{ frameId: e.frameId, kind: NAME_KIND[e.nameSource], text: e.name }] : []),
    { frameId: e.frameId, kind: "visible_text" as const, text: JSON.stringify(e.context) },
  ]);
}

export class ContextEngine {
  private readonly latest = new Map<string, ContextIR>();
  private readonly queue = new Map<string, Promise<unknown>>();
  private readonly cdp: CdpConnection;
  private readonly targets: TargetManager;

  constructor(cdp: CdpConnection, targets: TargetManager) {
    this.cdp = cdp;
    this.targets = targets;
  }

  /** Captures of one tab are serialized so revisions stay ordered. */
  capture(targetId: string, options: { query?: string } = {}): Promise<ContextResult> {
    const run = async (): Promise<ContextResult> => {
      const previous = this.latest.get(targetId);
      const revision = (previous?.revision ?? 0) + 1;
      const { ir, segments, origins } = await extractContext(this.cdp, this.targets, targetId, revision);
      this.latest.set(targetId, ir);
      const selected = options.query ? selectContext(ir, options.query) : null;
      const view = selected?.ir ?? ir;
      // A task query sends only the selected elements' text, not the whole page.
      const sent = selected ? elementSegments(view.elements) : segments;
      const known = new Map(view.frames.map((f) => [f.frameId, origins.get(f.frameId) ?? "null"]));
      const sourceId = `neia:${targetId}:${revision}:${Date.now()}`;
      return {
        ir,
        delta: previous ? diffContext(previous, ir) : null,
        ambiguous: selected?.ambiguous ?? false,
        wire: {
          source_id: sourceId,
          ...wireText(sourceId, sent, known, ir.capturedAt),
          compact_ir: JSON.stringify(view),
          source_uri: ir.page.url || null,
        },
      };
    };
    const next = (this.queue.get(targetId) ?? Promise.resolve()).then(run, run);
    this.queue.set(targetId, next);
    return next;
  }

  /** The last capture of a tab: the only element registry. */
  current(targetId: string): ContextIR | undefined {
    return this.latest.get(targetId);
  }

  reconcile(targetId: string, elementId: string): Promise<Reconciliation> {
    return reconcileElement(
      this.cdp, this.targets.frames, this.family(targetId), this.element(targetId, elementId),
    );
  }

  screenshot(
    targetId: string, elementId: string, options: { scroll?: boolean } = {},
  ): Promise<VisualResult> {
    const element = this.element(targetId, elementId);
    const origin = this.latest.get(targetId)?.provenance
      .find((p) => p.frameId === element.frameId)?.origin;
    return captureElement(
      this.cdp, this.targets.frames, this.family(targetId),
      this.targets.page(targetId).sessionId, element, { ...options, origin },
    );
  }

  forget(targetId: string): void {
    this.latest.delete(targetId);
    this.queue.delete(targetId);
  }

  private family(targetId: string) {
    return this.targets.frames.list(new Set(this.targets.family(targetId).map((t) => t.sessionId)));
  }

  private element(targetId: string, elementId: string): IRElement {
    const found = this.latest.get(targetId)?.elements.find((e) => e.id === elementId);
    if (!found) throw new NeiaError("TARGET_NOT_FOUND", `Unknown element reference ${elementId}`);
    return found;
  }
}
