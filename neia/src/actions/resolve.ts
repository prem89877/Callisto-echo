/**
 * Element identity, deterministic resolution, disambiguation and confidence.
 * No registry of its own: references are the Prompt 2 IR ids.
 *
 * Disambiguation: (1) every constraint in the query must match; (2) if several remain and
 * exactly one is visible and enabled, take it; (3) otherwise ambiguous. Scores, DOM order
 * and position never break a tie unless the user supplied `nth`.
 */
import type { ContextIR, IRElement } from "../context/ir.ts";
import { ActionFailure, type Candidate, type IdentityConfidence, type TargetQuery } from "./types.ts";

export type ResolvedBy = "reference" | "query" | "re_resolved";

const norm = (value: string | undefined | null) =>
  (value ?? "").toLowerCase().replace(/\s+/g, " ").trim();

const CONTEXT: Record<string, (e: IRElement) => string | undefined> = {
  label: (e) => e.context.label,
  form: (e) => e.context.form,
  dialog: (e) => e.context.dialog,
  navigation: (e) => e.context.navigation,
  heading: (e) => e.context.heading,
  cardTitle: (e) => e.context.card?.title,
  cardPrice: (e) => e.context.card?.price,
  row: (e) => e.context.cell?.row,
  column: (e) => e.context.cell?.column,
};

export function matches(element: IRElement, query: TargetQuery): boolean {
  if (query.role && norm(element.role) !== norm(query.role)) return false;
  if (query.tag && element.tag !== query.tag.toLowerCase()) return false;
  if (query.frameId && element.frameId !== query.frameId) return false;
  if (query.name !== undefined) {
    const name = norm(element.name);
    const wanted = norm(query.name);
    if (query.match === "contains" ? !wanted || !name.includes(wanted) : name !== wanted) {
      return false;
    }
  }
  return Object.entries(query.context ?? {}).every(
    ([key, wanted]) => wanted === undefined || norm(CONTEXT[key]?.(element)) === norm(wanted),
  );
}

export const toCandidate = (e: IRElement): Candidate =>
  ({ elementId: e.id, role: e.role || e.tag, name: e.name, context: e.context });

/** Semantic identity of a referenced element, used to find it again after a re-render. */
export function describeElement(element: IRElement): TargetQuery {
  const context: Record<string, string> = {};
  for (const [key, read] of Object.entries(CONTEXT)) {
    const value = read(element);
    if (value) context[key] = value;
  }
  return {
    role: element.role || undefined,
    tag: element.tag,
    name: element.name,
    context,
  };
}

/** True when every identity-bearing property is unchanged (layout and focus may differ). */
export function sameIdentity(a: IRElement, b: IRElement): boolean {
  return a.role === b.role && a.name === b.name && a.tag === b.tag
    && JSON.stringify(a.context) === JSON.stringify(b.context);
}

export function resolveQuery(ir: ContextIR, query: TargetQuery): IRElement {
  if (!Object.values(query).some((v) => v !== undefined)) {
    throw new ActionFailure("invalid_request", "Empty target query");
  }
  const all = ir.elements.filter((e) => matches(e, query));
  if (!all.length) throw new ActionFailure(notFoundCode(ir), "No element matches the target");
  if (query.nth !== undefined) {
    const picked = all[query.nth];
    if (!picked) throw new ActionFailure("element_not_found", `No match at position ${query.nth}`);
    return picked;
  }
  if (all.length === 1) return all[0];
  const usable = all.filter((e) => e.visible === true && !e.states.disabled);
  if (usable.length === 1) return usable[0];
  throw new ActionFailure(
    "ambiguous_target",
    `${all.length} elements match; ask which one`,
    (usable.length ? usable : all).slice(0, 8).map(toCandidate),
  );
}

/** Explains a miss using inspection warnings instead of reporting a bare "not found". */
function notFoundCode(ir: ContextIR) {
  const has = (code: string) => ir.warnings.some((w) => w.code === code);
  if (has("frame_not_inspectable")) return "oopif_unavailable" as const;
  if (has("shadow_not_inspectable")) return "shadow_not_inspectable" as const;
  if (ir.frames.some((f) => f.injection === "failed")) return "injection_failed" as const;
  if (ir.truncated || ir.reconciliation === "partial") return "incomplete_context" as const;
  return "element_not_found" as const;
}

/** Ordinal rubric, not a probability. Any "low" condition wins over "medium". */
export function identityConfidence(
  element: IRElement, ir: ContextIR, how: ResolvedBy, query?: TargetQuery,
): IdentityConfidence {
  const low: string[] = [];
  const medium: string[] = [];
  if (element.visible === null) low.push("visibility unknown");
  if (how !== "reference") {
    // A partial page cannot prove that the match is unique.
    if (ir.truncated) low.push("inspection truncated");
    if (ir.reconciliation === "partial") low.push("a frame was not inspected");
    if (element.nameSource === "none") low.push("no accessible name");
  }
  if (how === "re_resolved") medium.push("re-resolved after the reference went stale");
  if (query?.match === "contains") medium.push("partial name match");
  if (query?.nth !== undefined) medium.push("chosen by position");
  if (element.nameSource !== "ax" && element.nameSource !== "associated_label") {
    medium.push(`name from ${element.nameSource}`);
  }
  if (!element.evidence.includes("ax")) medium.push("absent from the accessibility tree");
  if (low.length) return { level: "low", reasons: [...low, ...medium] };
  if (medium.length) return { level: "medium", reasons: medium };
  return { level: "high", reasons: ["unique match with accessibility evidence"] };
}
