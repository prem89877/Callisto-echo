/** Incremental update protocol: deltas are ordered by revision and applied atomically. */
import { isDeepStrictEqual } from "node:util";
import { DELTA_VERSION, type ContextDelta, type ContextIR } from "./ir.ts";

function changes<T>(before: T[], after: T[], key: (item: T) => string) {
  const old = new Map(before.map((item) => [key(item), item]));
  const upserted = after.filter((item) => !isDeepStrictEqual(old.get(key(item)), item));
  const kept = new Set(after.map(key));
  return { upserted, removed: before.map(key).filter((k) => !kept.has(k)) };
}

export function diffContext(before: ContextIR, after: ContextIR): ContextDelta {
  if (before.documentId !== after.documentId) throw new Error("documentId mismatch");
  const frames = changes(before.frames, after.frames, (f) => f.frameId);
  const elements = changes(before.elements, after.elements, (e) => e.id);
  return {
    schemaVersion: DELTA_VERSION,
    documentId: after.documentId,
    baseRevision: before.revision,
    revision: after.revision,
    capturedAt: after.capturedAt,
    page: after.page,
    upsertedFrames: frames.upserted,
    removedFrames: frames.removed,
    upsertedElements: elements.upserted,
    removedElements: elements.removed,
    shadowRoots: isDeepStrictEqual(before.shadowRoots, after.shadowRoots) ? null : after.shadowRoots,
    warnings: isDeepStrictEqual(before.warnings, after.warnings) ? null : after.warnings,
    reconciliation: after.reconciliation,
    truncated: after.truncated,
    provenance: after.provenance,
  };
}

/** Throws on a revision gap: the consumer must then request a full snapshot. */
export function applyDelta(base: ContextIR, delta: ContextDelta): ContextIR {
  if (delta.documentId !== base.documentId || delta.baseRevision !== base.revision) {
    throw new Error(`Delta base ${delta.baseRevision} does not match revision ${base.revision}`);
  }
  const merge = <T>(items: T[], upserted: T[], removed: string[], key: (item: T) => string) => {
    const map = new Map(items.map((item) => [key(item), item]));
    for (const k of removed) map.delete(k);
    for (const item of upserted) map.set(key(item), item);
    return [...map.values()];
  };
  return {
    ...base,
    revision: delta.revision,
    capturedAt: delta.capturedAt,
    page: delta.page,
    frames: merge(base.frames, delta.upsertedFrames, delta.removedFrames, (f) => f.frameId),
    elements: merge(base.elements, delta.upsertedElements, delta.removedElements, (e) => e.id),
    shadowRoots: delta.shadowRoots ?? base.shadowRoots,
    warnings: delta.warnings ?? base.warnings,
    reconciliation: delta.reconciliation,
    truncated: delta.truncated,
    provenance: delta.provenance,
  };
}
