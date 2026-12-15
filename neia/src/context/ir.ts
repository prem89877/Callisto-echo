/** Versioned intermediate representation (neia.context-ir/1.x). All page strings are untrusted. */
import type { FrameIdentity } from "../frames/manager.ts";
import type { BrowserProvenance } from "../security.ts";
import type { ShadowRecord } from "../types.ts";

export const IR_VERSION = "neia.context-ir/1.1";
export const DELTA_VERSION = "neia.context-delta/1.1";

export interface Bounds {
  /** CSS pixels in the top-level viewport. */
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface AxStates {
  disabled?: boolean;
  checked?: "true" | "false" | "mixed";
  selected?: boolean;
  expanded?: boolean;
  focused?: boolean;
  required?: boolean;
  readonly?: boolean;
}

export interface ElementContext {
  label?: string;
  form?: string;
  dialog?: string;
  navigation?: string;
  heading?: string;
  card?: { title?: string; price?: string };
  cell?: { row?: string; column?: string };
}

export type NameSource = "ax" | "associated_label" | "attribute" | "text" | "none";
export type Evidence = "dom" | "ax" | "snapshot" | "hook";

export interface IRElement {
  /** `${frameId}:${generation}:${backendNodeId}` - never reused across documents. */
  id: string;
  frameId: string;
  generation: number;
  backendNodeId: number;
  tag: string;
  role: string;
  name: string;
  nameSource: NameSource;
  description: string | null;
  placeholder: string | null;
  /** Only for range-like widgets. Typed text is never copied. */
  value: string | null;
  hasValue: boolean;
  states: AxStates;
  context: ElementContext;
  /** backendNodeIds of shadow hosts, outermost first. */
  shadowHosts: number[];
  inClosedShadow: boolean;
  bounds: Bounds | null;
  visible: boolean | null;
  evidence: Evidence[];
  /** Heuristic identification quality in [0, 1]; not a probability. */
  confidence: number;
}

export type WarningCode =
  | "missing_accessible_name"
  | "label_text_mismatch"
  | "ax_missing"
  | "ax_unavailable"
  | "frame_not_inspectable"
  | "frame_transform_unavailable"
  | "hook_after_load"
  | "shadow_not_inspectable"
  | "shadow_reference_mismatch"
  | "inspection_limitation"
  | "truncated";

export interface IRWarning {
  code: WarningCode;
  frameId: string | null;
  elementId: string | null;
  detail: string;
}

export type IRFrame = Omit<FrameIdentity, "sessionId" | "executionContextId">;

export interface ContextIR {
  schemaVersion: typeof IR_VERSION;
  /** The tab's targetId. */
  documentId: string;
  revision: number;
  page: { url: string; title: string };
  capturedAt: string;
  frames: IRFrame[];
  elements: IRElement[];
  shadowRoots: ShadowRecord[];
  warnings: IRWarning[];
  reconciliation: "complete" | "partial";
  truncated: boolean;
  timings: { extractMs: number };
  /** One record per (frame, content kind). Added in 1.1. */
  provenance: BrowserProvenance[];
}

export interface ContextDelta {
  schemaVersion: typeof DELTA_VERSION;
  documentId: string;
  baseRevision: number;
  revision: number;
  capturedAt: string;
  page: ContextIR["page"];
  upsertedFrames: IRFrame[];
  removedFrames: string[];
  upsertedElements: IRElement[];
  removedElements: string[];
  /** Small lists are replaced whole, only when they changed. */
  shadowRoots: ShadowRecord[] | null;
  warnings: IRWarning[] | null;
  reconciliation: ContextIR["reconciliation"];
  truncated: boolean;
  /** Replaced whole on every delta (capture time changes). Added in 1.1. */
  provenance: BrowserProvenance[];
}

export function confidenceOf(
  element: Pick<IRElement, "nameSource" | "visible" | "bounds" | "evidence">,
): number {
  const name = { ax: 0.35, associated_label: 0.3, attribute: 0.2, text: 0.15, none: 0 };
  let score = 0.35 + name[element.nameSource];
  if (element.evidence.includes("ax")) score += 0.1;
  if (element.visible) score += 0.1;
  if (element.bounds) score += 0.1;
  return Math.round(Math.min(score, 1) * 100) / 100;
}
