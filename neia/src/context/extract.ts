/** Builds the IR for one tab: the page session plus its OOPIF sessions. */
import type { CdpConnection, CdpPayload } from "../cdp/connection.ts";
import { NeiaError, redactUrl } from "../errors.ts";
import type { TargetManager } from "../infra/targets.ts";
import { emptyInspection, inspectSession } from "../perception/inspect.ts";
import { axByBackendId, type AxInfo } from "./accessibility.ts";
import { ownerChain, quadBounds, type Offset } from "./geometry.ts";
import { provenanceBlock, type TextSegment } from "./provenance.ts";
import {
  confidenceOf, IR_VERSION, type ContextIR, type Evidence, type IRElement, type IRWarning,
  type NameSource, type WarningCode,
} from "./ir.ts";
import { walkDocument, type Candidate } from "./relationships.ts";

const MAX_ELEMENTS = 500;
const BATCH = 50;

interface Documents {
  frameId: string;
  candidates: Candidate[];
  childFrames: string[];
  ax: Map<number, AxInfo>;
  axAvailable: boolean;
  hooked: boolean;
}

/** backendNodeId -> rendered and not hidden, from one DOMSnapshot per process. */
async function visibility(cdp: CdpConnection, sessionId: string) {
  try {
    const { documents, strings } = await cdp.send(
      "DOMSnapshot.captureSnapshot",
      { computedStyles: ["visibility", "opacity"] },
      sessionId,
    );
    const map = new Map<number, boolean>();
    for (const doc of documents) {
      for (const id of doc.nodes.backendNodeId) map.set(id, false);
      doc.layout.nodeIndex.forEach((node: number, i: number) => {
        const [visible, opacity] = doc.layout.styles[i].map((s: number) => strings[s]);
        map.set(doc.nodes.backendNodeId[node], visible !== "hidden" && opacity !== "0");
      });
    }
    return map;
  } catch {
    return undefined;
  }
}

export function toElement(
  candidate: Candidate,
  frame: { frameId: string; generation: number },
  ax: AxInfo | undefined,
): IRElement {
  const { node, tag, attrs, context, text } = candidate;
  const attributeName = attrs["aria-label"] || attrs.title || attrs.alt || attrs.placeholder;
  // `value` is never used as a name: it may hold credentials or typed input.
  const sources: [NameSource, string | undefined][] = [
    ["ax", ax?.name],
    ["associated_label", context.label],
    ["attribute", attributeName],
    ["text", text],
  ];
  const [nameSource, name] = sources.find(([, value]) => value) ?? ["none", ""];
  const evidence: Evidence[] = ["dom"];
  if (ax) evidence.push("ax");
  return {
    id: `${frame.frameId}:${frame.generation}:${node.backendNodeId}`,
    frameId: frame.frameId,
    generation: frame.generation,
    backendNodeId: node.backendNodeId,
    tag,
    role: ax?.role || attrs.role || "",
    name: (name ?? "").slice(0, 200),
    nameSource,
    description: ax?.description || null,
    placeholder: attrs.placeholder?.slice(0, 200) || null,
    value: ax?.value ?? null,
    hasValue: ax?.hasValue ?? false,
    states: ax?.states ?? {},
    context,
    shadowHosts: candidate.shadowHosts,
    inClosedShadow: candidate.inClosedShadow,
    bounds: null,
    visible: null,
    evidence,
    confidence: 0,
  };
}

/** WCAG "label in name": the visible text should be part of the accessible name. */
export function labelMismatch(name: string, text: string): boolean {
  const clean = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
  return clean(text) !== "" && clean(name) !== "" && !clean(name).includes(clean(text))
    && !clean(text).includes(clean(name));
}

export async function extractContext(
  cdp: CdpConnection,
  targets: TargetManager,
  targetId: string,
  revision: number,
): Promise<{ ir: ContextIR; segments: TextSegment[]; origins: Map<string, string> }> {
  const started = performance.now();
  const [page, ...oopifs] = targets.family(targetId);
  await page.ready;
  const inspection = emptyInspection();
  const warnings: IRWarning[] = [];
  const warn = (code: WarningCode, detail: string, frameId: string | null = null,
    elementId: string | null = null) => warnings.push({ code, frameId, elementId, detail });
  const collected: { sessionId: string; documents: Documents[] }[] = [];
  let partial = false;

  for (const target of [page, ...oopifs]) {
    const documents: Documents[] = [];
    try {
      await target.ready;
      await inspectSession(cdp, target.sessionId, target.targetId, inspection, {
        onDocument: ({ document, frameId, axNodes, hook }) => {
          targets.frames.verifyHook(frameId, hook.status);
          targets.frames.setInspection(frameId, "ok");
          documents.push({
            frameId,
            ...walkDocument(document),
            ax: axByBackendId(axNodes),
            axAvailable: axNodes.length > 0,
            hooked: hook.status === "installed",
          });
        },
      });
      collected.push({ sessionId: target.sessionId, documents });
    } catch {
      partial = true;
      // For an OOPIF the targetId is its frameId.
      targets.frames.setInspection(target.targetId, "failed");
      if (target === page) throw new NeiaError("CDP_ERROR", `Page ${targetId} was not inspectable`);
      warn("frame_not_inspectable", "Out-of-process frame could not be inspected", target.targetId);
    }
  }

  // DOM ownership is the reliable source of parentage, including across processes.
  for (const { documents } of collected) {
    for (const doc of documents) {
      for (const child of doc.childFrames) targets.frames.setParent(child, doc.frameId);
    }
  }
  const sessionIds = new Set([page, ...oopifs].map((t) => t.sessionId));
  const frames = targets.frames.list(sessionIds);
  const elements: IRElement[] = [];
  let truncated = inspection.truncated;

  for (const { sessionId, documents } of collected) {
    const chain = await ownerChain(cdp, sessionId, frames);
    const offset: Offset | null = chain && (chain.at(-1)?.content ?? { x: 0, y: 0 });
    if (!offset) {
      warn("frame_transform_unavailable", "Bounds omitted for a transformed or unknown frame",
        documents[0]?.frameId ?? null);
    }
    const visible = await visibility(cdp, sessionId);
    const pending: IRElement[] = [];
    for (const doc of documents) {
      const frame = targets.frames.get(doc.frameId);
      if (!frame) {
        partial = true; // navigated or removed while being read
        continue;
      }
      if (!doc.axAvailable) warn("ax_unavailable", "No accessibility tree", doc.frameId);
      for (const candidate of doc.candidates) {
        if (elements.length + pending.length >= MAX_ELEMENTS) {
          truncated = true;
          break;
        }
        const ax = doc.ax.get(candidate.node.backendNodeId);
        const element = toElement(candidate, frame, ax);
        element.visible = visible?.get(element.backendNodeId) ?? null;
        if (visible) element.evidence.push("snapshot");
        if (candidate.shadowHosts.length && doc.hooked) element.evidence.push("hook");
        if (element.nameSource === "none") {
          warn("missing_accessible_name", element.tag, element.frameId, element.id);
        } else if (ax && ["button", "link"].includes(ax.role)
          && labelMismatch(ax.name, candidate.text)) {
          warn("label_text_mismatch", "Visible text differs from accessible name",
            element.frameId, element.id);
        }
        if (!ax && element.visible && doc.axAvailable) {
          warn("ax_missing", "Visible element is absent from the accessibility tree",
            element.frameId, element.id);
        }
        pending.push(element);
      }
    }
    for (let i = 0; i < pending.length; i += BATCH) {
      await Promise.all(pending.slice(i, i + BATCH).map(async (element) => {
        if (offset && element.visible !== false) {
          try {
            const { quads } = await cdp.send(
              "DOM.getContentQuads", { backendNodeId: element.backendNodeId }, sessionId,
            );
            if (quads.length) element.bounds = quadBounds(quads[0], offset);
          } catch {
            /* not rendered */
          }
        }
        element.confidence = confidenceOf(element);
      }));
    }
    elements.push(...pending);
  }

  for (const frame of frames) {
    if (frame.injection === "after_load") {
      warn("hook_after_load", "Document predates the hook; earlier shadow roots were not captured",
        frame.frameId);
    }
  }
  for (const root of inspection.shadowRoots) {
    if (root.states.includes("detected_not_inspectable")) {
      warn("shadow_not_inspectable", `host <${root.hostTag}>`, root.frameId);
    }
    if (root.referenceMismatch) {
      warn("shadow_reference_mismatch", `host <${root.hostTag}>`, root.frameId);
    }
  }
  for (const limitation of inspection.limitations) warn("inspection_limitation", limitation);
  if (truncated) warn("truncated", "Element, text or subtree cap reached");

  // Accessibility names can differ from any DOM text (aria-*), so AISL must see them as well.
  const segments: TextSegment[] = inspection.title
    ? [{ frameId: inspection.mainFrameId, kind: "document", text: inspection.title }]
    : [];
  segments.push(...inspection.segments);
  const seen = new Set(segments.map((s) => JSON.stringify([s.frameId, s.text])));
  for (const element of elements) {
    for (const value of [element.nameSource === "ax" ? element.name : "", element.description]) {
      const key = JSON.stringify([element.frameId, value]);
      if (!value || seen.has(key)) continue;
      seen.add(key);
      segments.push({ frameId: element.frameId, kind: "accessibility", text: value });
    }
  }

  const { targetInfo } = await cdp.send("Target.getTargetInfo", { targetId }) as CdpPayload;
  const capturedAt = new Date().toISOString();
  const keys = [
    ...frames.map((f) => ({ frameId: f.frameId, kind: "document" as const })),
    ...segments,
  ];
  const ir: ContextIR = {
    schemaVersion: IR_VERSION,
    documentId: targetId,
    revision,
    page: { url: redactUrl(targetInfo.url), title: inspection.title.slice(0, 300) },
    capturedAt,
    frames: frames.map(({ sessionId: _s, executionContextId: _e, ...frame }) => frame),
    elements,
    shadowRoots: inspection.shadowRoots,
    warnings,
    reconciliation: partial ? "partial" : "complete",
    truncated,
    timings: { extractMs: Math.round(performance.now() - started) },
    provenance: provenanceBlock(targetId, keys, inspection.origins, capturedAt),
  };
  return { ir, segments, origins: inspection.origins };
}
