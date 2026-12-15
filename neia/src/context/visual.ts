/**
 * On-demand visual evidence: cropped screenshot plus hit test. Never taken automatically.
 * Screenshots are sensitive and untrusted, and are NOT covered by AISL text scanning.
 */
import type { CdpConnection, CdpPayload } from "../cdp/connection.ts";
import type { FrameIdentity, FrameManager } from "../frames/manager.ts";
import { attributes } from "../perception/inspect.ts";
import { provenanceFor, type BrowserProvenance } from "../security.ts";
import { ownerChain, quadBounds } from "./geometry.ts";
import type { Bounds, IRElement } from "./ir.ts";
import { UNSCANNED_VISUAL_TAINT } from "./provenance.ts";

export type HitTest = "target" | "occluded" | "unknown";

export interface VisualEvidence {
  elementId: string;
  frameId: string;
  generation: number;
  takenAt: string;
  viewport: { width: number; height: number };
  scroll: { x: number; y: number };
  deviceScaleFactor: number;
  crop: Bounds;
  hitTest: HitTest;
  pngBase64: string;
  /** Untrusted, and tainted as not covered by AISL text scanning. */
  provenance: BrowserProvenance;
}

export type VisualResult =
  | { status: "captured"; evidence: VisualEvidence }
  | { status: "stale_document" | "not_rendered" | "not_in_viewport" | "sensitive_element"
      | "transform_unsupported" };

/** Evidence is current only for the same document and for a short time. */
export function isFresh(
  evidence: Pick<VisualEvidence, "frameId" | "generation" | "takenAt">,
  frames: FrameManager,
  maxAgeMs = 2_000,
): boolean {
  return frames.get(evidence.frameId)?.generation === evidence.generation
    && Date.now() - Date.parse(evidence.takenAt) <= maxAgeMs;
}

export function cropBounds(target: Bounds, view: { width: number; height: number }, pad = 8) {
  const x = Math.max(0, target.x - pad);
  const y = Math.max(0, target.y - pad);
  const width = Math.min(view.width, target.x + target.width + pad) - x;
  const height = Math.min(view.height, target.y + target.height + pad) - y;
  return width > 0 && height > 0 ? { x, y, width, height } : null;
}

function ids(node: CdpPayload, out = new Set<number>()) {
  out.add(node.backendNodeId);
  for (const child of [...(node.children ?? []), ...(node.shadowRoots ?? [])]) ids(child, out);
  return out;
}

async function hits(
  cdp: CdpConnection, sessionId: string, x: number, y: number, expected: Set<number>,
): Promise<HitTest> {
  try {
    // Unlike content quads, getNodeForLocation takes document coordinates: add the scroll.
    const { cssVisualViewport } = await cdp.send("Page.getLayoutMetrics", {}, sessionId);
    const { backendNodeId } = await cdp.send("DOM.getNodeForLocation", {
      x: Math.round(x + cssVisualViewport.pageX),
      y: Math.round(y + cssVisualViewport.pageY),
      includeUserAgentShadowDOM: false,
    }, sessionId);
    return expected.has(backendNodeId) ? "target" : "occluded";
  } catch {
    return "unknown";
  }
}

export type LocateResult =
  | {
      status: "located";
      /** Click point and crop are in top-level viewport CSS pixels. */
      center: { x: number; y: number };
      crop: Bounds;
      hitTest: HitTest;
      view: CdpPayload;
      viewport: { width: number; height: number };
      deviceScaleFactor: number;
    }
  | { status: "stale_document" | "not_rendered" | "not_in_viewport" | "transform_unsupported" };

/** Where an element is and whether it is on top. Shared by screenshots and clicks. */
export async function locateElement(
  cdp: CdpConnection,
  frames: FrameManager,
  family: FrameIdentity[],
  pageSessionId: string,
  element: IRElement,
  options: { scroll?: boolean } = {},
): Promise<LocateResult> {
  const frame = frames.get(element.frameId);
  if (!frame || frame.generation !== element.generation) return { status: "stale_document" };
  const { sessionId } = frame;
  const { backendNodeId } = element;
  try {
    const { node } = await cdp.send(
      "DOM.describeNode", { backendNodeId, depth: -1, pierce: true }, sessionId,
    );
    // Scrolling changes page state, so only on request.
    if (options.scroll) await cdp.send("DOM.scrollIntoViewIfNeeded", { backendNodeId }, sessionId);
    const chain = await ownerChain(cdp, sessionId, family);
    if (!chain) return { status: "transform_unsupported" };
    const { quads } = await cdp.send("DOM.getContentQuads", { backendNodeId }, sessionId);
    if (!quads.length) return { status: "not_rendered" };
    const bounds = quadBounds(quads[0], chain.at(-1)?.content);
    const metrics = await cdp.send("Page.getLayoutMetrics", {}, pageSessionId);
    const view = metrics.cssVisualViewport;
    const viewport = { width: view.clientWidth, height: view.clientHeight };
    const cx = bounds.x + bounds.width / 2;
    const cy = bounds.y + bounds.height / 2;
    const crop = cropBounds(bounds, viewport);
    if (!crop || cx < 0 || cy < 0 || cx > viewport.width || cy > viewport.height) {
      return { status: "not_in_viewport" };
    }
    // Test inside the element's process, then check nothing in a parent covers the iframe.
    const local = chain.at(-1)?.content ?? { x: 0, y: 0 };
    let hitTest = await hits(cdp, sessionId, cx - local.x, cy - local.y, ids(node));
    for (const step of chain) {
      if (hitTest !== "target") break;
      hitTest = await hits(cdp, step.sessionId, cx - step.offset.x, cy - step.offset.y,
        new Set([step.backendNodeId]));
    }
    return {
      status: "located",
      center: { x: cx, y: cy },
      crop,
      hitTest,
      view,
      viewport,
      deviceScaleFactor: metrics.visualViewport.clientWidth / view.clientWidth,
    };
  } catch {
    return { status: "not_rendered" };
  }
}

export async function captureElement(
  cdp: CdpConnection,
  frames: FrameManager,
  family: FrameIdentity[],
  pageSessionId: string,
  element: IRElement,
  options: { scroll?: boolean; origin?: string } = {},
): Promise<VisualResult> {
  const frame = frames.get(element.frameId);
  if (!frame || frame.generation !== element.generation) return { status: "stale_document" };
  try {
    const { node } = await cdp.send(
      "DOM.describeNode", { backendNodeId: element.backendNodeId }, frame.sessionId,
    );
    if (node.localName === "input" && attributes(node).type?.toLowerCase() === "password") {
      return { status: "sensitive_element" };
    }
    const located = await locateElement(cdp, frames, family, pageSessionId, element, options);
    if (located.status !== "located") return located;
    const { crop, view, viewport, hitTest, deviceScaleFactor } = located;
    const { data } = await cdp.send("Page.captureScreenshot", {
      format: "png",
      clip: { ...crop, x: crop.x + view.pageX, y: crop.y + view.pageY, scale: 1 },
    }, pageSessionId);
    const takenAt = new Date().toISOString();
    return {
      status: "captured",
      evidence: {
        elementId: element.id,
        frameId: element.frameId,
        generation: element.generation,
        takenAt,
        viewport,
        scroll: { x: view.pageX, y: view.pageY },
        deviceScaleFactor,
        crop,
        hitTest,
        pngBase64: data,
        provenance: provenanceFor({
          sourceId: element.id, origin: options.origin ?? "null", frameId: element.frameId,
          capturedAt: takenAt, contentKind: "document", taint: [UNSCANNED_VISUAL_TAINT],
        }),
      },
    };
  } catch {
    return { status: "not_rendered" };
  }
}
