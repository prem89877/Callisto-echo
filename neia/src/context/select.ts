/** Task-specific selection and a human-readable debugging view. No model calls. */
import type { ContextIR, IRElement } from "./ir.ts";

const words = (text: string): string[] => text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];

export function score(element: IRElement, query: string): number {
  const { context } = element;
  const weighted: [number, (string | undefined | null)[]][] = [
    [3, [element.name]],
    [2, [element.description, element.placeholder, context.label]],
    [1.5, [context.card?.title, context.card?.price, context.cell?.row, context.cell?.column,
      context.heading, context.form, context.dialog, context.navigation]],
    [1, [element.role, element.tag]],
  ];
  return [...new Set(words(query))].reduce((total, word) => {
    const best = weighted.find(([, texts]) => texts.some((t) => t && words(t).includes(word)));
    return total + (best?.[0] ?? 0);
  }, 0);
}

export interface Selection {
  ir: ContextIR;
  /** The best matches tie: ask the user instead of guessing. */
  ambiguous: boolean;
}

export function selectContext(ir: ContextIR, query: string, limit = 10): Selection {
  const ranked = ir.elements
    .map((element) => ({ element, score: score(element, query) }))
    .filter((r) => r.score > 0 && r.element.visible !== false)
    .sort((a, b) => b.score - a.score || b.element.confidence - a.element.confidence)
    // Weak matches are irrelevant context for the agent.
    .filter((r, _i, all) => r.score >= all[0].score / 2)
    .slice(0, limit);
  const elements = ranked.map((r) => r.element);
  const ids = new Set(elements.map((e) => e.id));
  const byFrame = new Map(ir.frames.map((f) => [f.frameId, f]));
  const frameIds = new Set<string>();
  for (const element of elements) {
    for (let id: string | null = element.frameId; id && !frameIds.has(id);) {
      frameIds.add(id);
      id = byFrame.get(id)?.parentFrameId ?? null;
    }
  }
  const hosts = new Set(elements.flatMap((e) => e.shadowHosts.map((h) => `${e.frameId}:${h}`)));
  return {
    ambiguous: ranked.length > 1 && ranked[0].score === ranked[1].score,
    ir: {
      ...ir,
      elements,
      frames: ir.frames.filter((f) => frameIds.has(f.frameId)),
      provenance: ir.provenance.filter((p) => frameIds.has(p.frameId)),
      shadowRoots: ir.shadowRoots.filter((r) => hosts.has(`${r.frameId}:${r.hostBackendNodeId}`)),
      warnings: ir.warnings.filter((w) =>
        w.elementId ? ids.has(w.elementId) : !w.frameId || frameIds.has(w.frameId)),
    },
  };
}

export function renderDebug(ir: ContextIR): string {
  const lines = [`${ir.page.title} <${ir.page.url}> rev ${ir.revision} (${ir.reconciliation})`];
  for (const frame of ir.frames) {
    lines.push(`[frame ${frame.frameId.slice(0, 8)}${frame.isOopif ? " OOPIF" : ""} `
      + `gen ${frame.generation} ${frame.injection}/${frame.capability}] ${frame.url}`);
    for (const e of ir.elements.filter((x) => x.frameId === frame.frameId)) {
      const c = e.context;
      const where = [c.dialog && `dialog:${c.dialog}`, c.form && `form:${c.form}`,
        c.card?.title && `card:${c.card.title}`].filter(Boolean).join(" ");
      lines.push(`  ${"#".repeat(e.shadowHosts.length)}${e.role || e.tag} "${e.name}" `
        + `${where}${e.visible === false ? " (hidden)" : ""}`.trimEnd());
    }
  }
  for (const w of ir.warnings) lines.push(`! ${w.code}: ${w.detail}`);
  return lines.join("\n");
}
