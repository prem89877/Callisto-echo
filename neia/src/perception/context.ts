import { provenanceBlock, wireText, type TextSegment } from "../context/provenance.ts";
import { redactUrl } from "../errors.ts";
import type { NeiaSnapshotWire, PageSnapshot } from "../types.ts";
import type { Inspection } from "./inspect.ts";

export function buildSnapshot(sourceId: string, url: string, inspection: Inspection): PageSnapshot {
  const capturedAt = new Date().toISOString();
  const keys = [
    ...[...inspection.origins.keys()].map((frameId) => ({ frameId, kind: "document" as const })),
    ...inspection.segments,
  ];
  return {
    schemaVersion: "neia.page-snapshot/1.1",
    sourceId,
    url: redactUrl(url),
    title: inspection.title.slice(0, 300),
    capturedAt,
    frames: inspection.frames,
    elements: inspection.elements,
    shadowRoots: inspection.shadowRoots,
    limitations: inspection.limitations,
    truncated: inspection.truncated,
    provenance: provenanceBlock(sourceId, keys, inspection.origins, capturedAt),
  };
}

/**
 * All text is UNTRUSTED page content. It must pass AISL
 * (AISLNEIAAdapter.scan_snapshot) before reaching any model context.
 */
export function toWire(snapshot: PageSnapshot, segments: TextSegment[]): NeiaSnapshotWire {
  const title: TextSegment[] = snapshot.title
    ? [{ frameId: titleFrame(snapshot), kind: "document", text: snapshot.title }]
    : [];
  const origins = new Map(snapshot.provenance.map((p) => [p.frameId, p.origin]));
  return {
    source_id: snapshot.sourceId,
    compact_ir: JSON.stringify(snapshot),
    source_uri: snapshot.url || null,
    ...wireText(snapshot.sourceId, [...title, ...segments], origins, snapshot.capturedAt),
  };
}

/** The first inspected frame is the main one; frames keep inspection order. */
const titleFrame = (snapshot: PageSnapshot) => snapshot.frames[0]?.frameId ?? "";
