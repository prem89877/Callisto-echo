/** Failure classification and the retry rules. Recovery never weakens a safety control. */
import { NeiaError } from "../errors.ts";
import { classifySecurityFailure } from "../security.ts";
import {
  ActionFailure, type ActionKind, type Escalation, type FailureCode, type SecurityClass,
} from "./types.ts";

interface Strategy {
  /** May be retried after re-inspection, if the dispatch rules below also allow it. */
  retry: boolean;
  escalate: Escalation;
}

const again: Strategy = { retry: true, escalate: "human" };
const ask: Strategy = { retry: false, escalate: "clarify" };
const stop: Strategy = { retry: false, escalate: "human" };

export const STRATEGIES: Record<FailureCode, Strategy> = {
  element_not_found: again,
  ambiguous_target: ask,
  stale_reference: ask,
  low_confidence: ask,
  timeout: again,
  navigation_failed: again,
  navigation_blocked: stop,
  frame_detached: again,
  shadow_not_inspectable: stop,
  not_interactable: again,
  occluded: again,
  click_failed: again,
  unexpected_dialog: stop,
  network_failed: again,
  layout_changed: ask,
  verification_failed: again,
  incomplete_context: again,
  dom_ax_mismatch: again,
  interception_failed: stop,
  injection_failed: stop,
  cdp_failed: again,
  oopif_unavailable: again,
  approval_required: { retry: false, escalate: "approve" },
  approval_denied: { retry: false, escalate: "none" },
  sensitive_field: stop,
  human_step_required: stop,
  download_blocked: stop,
  duplicate_request: { retry: false, escalate: "none" },
  invalid_request: { retry: false, escalate: "none" },
};

/** Security class of every failure code. The Record type makes a new code fail the typecheck. */
export const SECURITY_CLASSES: Record<FailureCode, SecurityClass> = {
  navigation_blocked: "block",
  download_blocked: "block",
  approval_denied: "block",
  interception_failed: "block",
  injection_failed: "block",
  approval_required: "human",
  human_step_required: "human",
  sensitive_field: "human",
  element_not_found: "retry",
  timeout: "retry",
  navigation_failed: "retry",
  frame_detached: "retry",
  not_interactable: "retry",
  occluded: "retry",
  click_failed: "retry",
  network_failed: "retry",
  incomplete_context: "retry",
  dom_ax_mismatch: "retry",
  cdp_failed: "retry",
  oopif_unavailable: "retry",
  ambiguous_target: "record",
  stale_reference: "record",
  low_confidence: "record",
  layout_changed: "record",
  unexpected_dialog: "record",
  shadow_not_inspectable: "record",
  verification_failed: "record",
  duplicate_request: "record",
  invalid_request: "record",
};

/** A security gate's own code decides first; a dispatched action is never classed "retry". */
export function securityClassOf(code: FailureCode, dispatched: boolean, securityCode?: string): SecurityClass {
  const found = securityCode ? classifySecurityFailure(securityCode) : SECURITY_CLASSES[code];
  return dispatched && found === "retry" ? "record" : found;
}

/** Repeating these after dispatch ends in the same state. */
const IDEMPOTENT: ReadonlySet<ActionKind> = new Set(["fill", "select", "navigate", "wait", "switch_tab"]);

export function mayRetry(
  code: FailureCode, kind: ActionKind, dispatched: boolean, consequential: boolean,
): boolean {
  if (!STRATEGIES[code].retry) return false;
  if (!dispatched) return true;
  return !consequential && IDEMPOTENT.has(kind);
}

export function classify(error: unknown): { code: FailureCode; message: string } {
  if (error instanceof ActionFailure) return { code: error.code, message: error.message };
  if (error instanceof NeiaError) {
    const code: FailureCode = error.code === "CDP_TIMEOUT" ? "timeout"
      : error.code === "NAVIGATION_FAILED" ? "navigation_failed"
      : error.code === "TARGET_NOT_FOUND" ? "element_not_found"
      : "cdp_failed";
    // CDP messages can echo page data; only the code and method name are kept.
    return { code, message: error.message.slice(0, 120) };
  }
  return { code: "cdp_failed", message: "Unexpected browser error" };
}
