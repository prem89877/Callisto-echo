/** NEIA shared contracts. Erasable TypeScript only (runs with --experimental-strip-types). */

import type { BrowserProvenance } from "./security.ts";

export type LifecycleState = "idle" | "starting" | "running" | "stopping" | "stopped" | "crashed";

/** Evidence about one host's ShadowRoot. Several may apply; none implies another. */
export type ShadowInspectionState =
  | "js_reference_captured" // the early hook holds the live ShadowRoot
  | "cdp_serialized" // CDP returned a serialized representation
  | "alternative_detected" // seen another way (e.g. open host.shadowRoot)
  | "detected_not_inspectable" // exists, but contents could not be read
  | "not_detected"
  | "uncertain"; // inspection capability unavailable

export type HookStatus =
  | "installed"
  | "late" // installed after the document already had content
  | "tampered" // attachShadow no longer is our wrapper
  | "unavailable"; // could not be checked

export interface HookReport {
  status: HookStatus;
  captured: number;
  failures: number;
}

export interface ShadowRecord {
  hostBackendNodeId: number;
  hostTag: string;
  frameId: string;
  mode: "open" | "closed" | "unknown";
  states: ShadowInspectionState[];
  /** Set when CDP shows a root the hook did not capture. */
  hookMiss?: "hook_late" | "hook_tampered" | "hook_unavailable" | "declarative_or_prehook";
  /** Captured reference and CDP disagree about which root the host has. */
  referenceMismatch?: boolean;
  descendantCount: number;
}

export interface FrameReport {
  frameId: string;
  url: string;
  hook: HookReport;
  accessibility: "ok" | "unavailable";
}

export interface ElementRef {
  /** `${targetId}:${backendNodeId}` - valid only until the document changes. */
  ref: string;
  frameId: string;
  tag: string;
  role: string;
  name: string;
  shadowDepth: number;
  inClosedShadow: boolean;
}

export interface PageSnapshot {
  schemaVersion: "neia.page-snapshot/1.1";
  sourceId: string;
  url: string;
  title: string;
  capturedAt: string;
  frames: FrameReport[];
  elements: ElementRef[];
  shadowRoots: ShadowRecord[];
  limitations: string[];
  truncated: boolean;
  /** One record per (frame, content kind). Added in 1.1. */
  provenance: BrowserProvenance[];
}

export interface ProvenanceWire {
  source_id: string;
  origin: string;
  frame_id: string;
  captured_at: string;
  content_kind: BrowserProvenance["contentKind"];
  trust: "untrusted";
  taint: string[];
}

export interface SegmentWire {
  text: string;
  /** Index into `provenance`. */
  provenance: number;
}

/** Field names match the Python `NEIAPageSnapshot` (backend/app/aisl/neia_adapter.py). */
export interface NeiaSnapshotWire {
  source_id: string;
  raw_content: string;
  compact_ir: string;
  source_uri: string | null;
  provenance: ProvenanceWire[];
  segments: SegmentWire[];
}

export interface NetworkObservation {
  /** Monotonic, so observations stay addressable after old ones are dropped. */
  seq: number;
  /** CDP resource type, e.g. Document, XHR, Fetch. */
  resourceType?: string;
  sessionId: string;
  kind: "request" | "response" | "failed";
  requestId: string;
  /** Query string, fragment and credentials removed. */
  url: string;
  method?: string;
  status?: number;
  error?: string;
}
