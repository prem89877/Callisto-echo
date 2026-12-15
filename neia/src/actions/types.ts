/**
 * Prompt 3/5 contracts (neia.action-result/1.0). Erasable TypeScript only.
 * Every page-derived string (names, context, dialog text) is UNTRUSTED.
 */
import type { AxStates, ElementContext } from "../context/ir.ts";

export const ACTION_VERSION = "neia.action-result/1.0";

export interface TargetQuery {
  role?: string;
  name?: string;
  /** Default "exact" (case and whitespace insensitive). */
  match?: "exact" | "contains";
  tag?: string;
  frameId?: string;
  context?: {
    label?: string; form?: string; dialog?: string; navigation?: string; heading?: string;
    cardTitle?: string; cardPrice?: string; row?: string; column?: string;
  };
  /** 0-based document order. Only when the user named a position. */
  nth?: number;
}

export type Target = { elementId: string } | { query: TargetQuery };

export type Expectation =
  | { type: "url"; includes: string }
  | { type: "text"; includes: string; present?: boolean }
  | { type: "element"; query: TargetQuery; present?: boolean }
  /** State of the acted-on element. */
  | { type: "state"; states: AxStates };

export type KeyName =
  | "Enter" | "Tab" | "Escape" | "Backspace" | "Delete" | "Space" | "Home" | "End"
  | "PageUp" | "PageDown" | "ArrowUp" | "ArrowDown" | "ArrowLeft" | "ArrowRight";

/** What a screenshot says about itself. Enough to prove it still describes the live page. */
export interface VisualRef { elementId: string; frameId: string; generation: number; takenAt: string; }

interface Base {
  /** Idempotency key: a dispatched id is never dispatched again. */
  id: string;
  targetId: string;
  /** Verification / wait budget. Default 5000 ms; navigation 30000 ms. */
  timeoutMs?: number;
  expect?: Expectation;
  /** Callers may raise the risk class, never lower it. */
  consequential?: true;
  /**
   * The screenshot this action was planned from. A stale one (new document, too old, or of a
   * different element) is refused before anything is dispatched.
   */
  visualEvidence?: VisualRef;
}

export type ActionRequest = Base & (
  | { kind: "click"; target: Target }
  | { kind: "fill" | "type"; target: Target; text: string }
  | { kind: "select"; target: Target; values: string[] }
  | { kind: "press"; key: KeyName; target?: Target }
  | { kind: "scroll"; target?: Target; deltaY?: number }
  | { kind: "navigate"; url: string }
  | { kind: "wait"; expect: Expectation }
  | { kind: "dialog"; accept: boolean; promptText?: string }
  | { kind: "new_tab"; url?: string }
  | { kind: "switch_tab" }
  | { kind: "close_tab" }
);

export type ActionKind = ActionRequest["kind"];

/**
 * dispatched: input sent, verification not finished.  completed: an effect was observed.
 * verified: the success criterion was met.  failed: did not take effect.
 * uncertain: may or may not have taken effect - never retry blindly.
 */
export type ActionState = "dispatched" | "completed" | "verified" | "failed" | "uncertain";

export type FailureCode =
  | "element_not_found" | "ambiguous_target" | "stale_reference" | "low_confidence"
  | "timeout" | "navigation_failed" | "navigation_blocked" | "frame_detached"
  | "shadow_not_inspectable" | "not_interactable" | "occluded" | "click_failed"
  | "unexpected_dialog" | "network_failed" | "layout_changed" | "verification_failed"
  | "incomplete_context" | "dom_ax_mismatch" | "interception_failed" | "injection_failed"
  | "cdp_failed" | "oopif_unavailable" | "approval_required" | "approval_denied"
  | "sensitive_field" | "duplicate_request" | "invalid_request"
  | "human_step_required" | "download_blocked";

/** How a failure is handled from a security point of view. It never grants a retry by itself. */
export type SecurityClass = "block" | "human" | "retry" | "record";

export type Escalation = "none" | "clarify" | "approve" | "human";

export type ConfidenceLevel = "high" | "medium" | "low";

/** Confidence in WHICH element this is. It says nothing about the action's outcome. */
export interface IdentityConfidence {
  level: ConfidenceLevel;
  reasons: string[];
}

export interface Candidate {
  elementId: string;
  role: string;
  name: string;
  context: ElementContext;
}

export interface NetworkSummary {
  requests: number;
  documentStatus: number | null;
  failed: number;
  errorResponses: number;
}

export interface ActionEvidence {
  urlChanged: boolean;
  newDocument: boolean;
  mutations: number;
  dialogsAdded: number;
  jsDialog: { type: string; message: string } | null;
  newTabs: string[];
  network: NetworkSummary;
}

export interface ActionResult {
  schemaVersion: typeof ACTION_VERSION;
  requestId: string;
  kind: ActionKind;
  state: ActionState;
  dispatched: boolean;
  consequential: boolean;
  failure: { code: FailureCode; message: string; securityClass?: SecurityClass } | null;
  identity: IdentityConfidence | null;
  elementId: string | null;
  candidates: Candidate[];
  evidence: ActionEvidence;
  retrySafe: boolean;
  escalate: Escalation;
  attempts: number;
  newTargetId: string | null;
  timings: { totalMs: number; verifyMs: number; captures: number };
}

export const emptyEvidence = (): ActionEvidence => ({
  urlChanged: false, newDocument: false, mutations: 0, dialogsAdded: 0, jsDialog: null,
  newTabs: [], network: { requests: 0, documentStatus: null, failed: 0, errorResponses: 0 },
});

export class ActionFailure extends Error {
  readonly code: FailureCode;
  readonly candidates: Candidate[];

  /** The SecurityBoundaryError code behind this failure, when a security gate caused it. */
  readonly securityCode?: string;

  constructor(code: FailureCode, message: string, candidates: Candidate[] = [], securityCode?: string) {
    super(message);
    this.securityCode = securityCode;
    this.name = "ActionFailure";
    this.code = code;
    this.candidates = candidates;
  }
}
