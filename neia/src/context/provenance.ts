/**
 * Provenance for extracted browser text. NEIA only records where text came from;
 * injection detection belongs to AISL.
 */
import { provenanceFor, type BrowserProvenance } from "../security.ts";
import type { ProvenanceWire, SegmentWire } from "../types.ts";

export type ContentKind = BrowserProvenance["contentKind"];

export interface TextSegment {
  frameId: string;
  kind: ContentKind;
  text: string;
}

/** Added to screenshots: AISL scans text only. */
export const UNSCANNED_VISUAL_TAINT = "not-covered-by-aisl-text-scanning";

/**
 * One record per (frame, content kind). `origins` holds each frame's own origin; a frame that
 * is missing from it is treated as opaque, never as its parent's origin.
 */
export function provenanceBlock(
  sourceId: string,
  keys: { frameId: string; kind: ContentKind }[],
  origins: ReadonlyMap<string, string>,
  capturedAt: string,
): BrowserProvenance[] {
  const records = new Map<string, BrowserProvenance>();
  for (const { frameId, kind } of keys) {
    const key = JSON.stringify([frameId, kind]);
    if (records.has(key)) continue;
    records.set(key, provenanceFor({
      sourceId, origin: origins.get(frameId) ?? "null", frameId, capturedAt, contentKind: kind,
    }));
  }
  return [...records.values()];
}

/** Python field names. `raw_content` is exactly the segments joined, so no text lacks provenance. */
export function wireText(
  sourceId: string,
  segments: TextSegment[],
  origins: ReadonlyMap<string, string>,
  capturedAt: string,
): { raw_content: string; provenance: ProvenanceWire[]; segments: SegmentWire[] } {
  // Every known frame gets a document record, even one without any text.
  const keys = [
    ...[...origins.keys()].map((frameId) => ({ frameId, kind: "document" as ContentKind })),
    ...segments,
  ];
  const block = provenanceBlock(sourceId, keys, origins, capturedAt);
  const index = new Map(block.map((p, i) => [JSON.stringify([p.frameId, p.contentKind]), i]));
  return {
    raw_content: segments.map((s) => s.text).join("\n"),
    provenance: block.map((p) => ({
      source_id: p.sourceId, origin: p.origin, frame_id: p.frameId, captured_at: p.capturedAt,
      content_kind: p.contentKind, trust: p.trust, taint: [...p.taint],
    })),
    segments: segments.map((s) => ({
      text: s.text, provenance: index.get(JSON.stringify([s.frameId, s.kind]))!,
    })),
  };
}
