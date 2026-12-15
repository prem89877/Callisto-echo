/** Coordinate transforms. Same-process frames already report local-root coordinates. */
import type { CdpConnection } from "../cdp/connection.ts";
import type { FrameIdentity } from "../frames/manager.ts";
import type { Bounds } from "./ir.ts";

export interface Offset {
  x: number;
  y: number;
}

export function quadBounds(quad: number[], offset: Offset = { x: 0, y: 0 }): Bounds {
  const xs = [quad[0], quad[2], quad[4], quad[6]];
  const ys = [quad[1], quad[3], quad[5], quad[7]];
  const x = Math.min(...xs);
  const y = Math.min(...ys);
  const round = (n: number) => Math.round(n * 100) / 100;
  return {
    x: round(x + offset.x),
    y: round(y + offset.y),
    width: round(Math.max(...xs) - x),
    height: round(Math.max(...ys) - y),
  };
}

/** True only for a pure translation: rotated, skewed or scaled iframes are not supported. */
export function isTranslation(borderQuad: number[], layoutWidth: number, layoutHeight: number) {
  const [x1, y1, x2, y2, x3, y3, x4, y4] = borderQuad;
  const near = (a: number, b: number) => Math.abs(a - b) <= 1;
  return near(y1, y2) && near(x2, x3) && near(y3, y4) && near(x4, x1)
    && near(x2 - x1, layoutWidth) && near(y4 - y1, layoutHeight);
}

export interface OwnerStep {
  /** The iframe element in the parent's session. */
  sessionId: string;
  backendNodeId: number;
  /** Offset of that parent session in top-level coordinates. */
  offset: Offset;
  /** Position of the iframe content box in top-level coordinates. */
  content: Offset;
}

/**
 * Chain of iframe owners from the top document down to `sessionId`, or null when a transform
 * cannot be expressed as a translation. The top-level session yields an empty chain.
 */
export async function ownerChain(
  cdp: CdpConnection,
  sessionId: string,
  frames: FrameIdentity[],
): Promise<OwnerStep[] | null> {
  const root = frames.find((f) => f.sessionId === sessionId
    && !frames.some((p) => p.frameId === f.parentFrameId && p.sessionId === sessionId));
  if (!root?.isOopif) return [];
  const parent = frames.find((f) => f.frameId === root.parentFrameId);
  if (!parent) return null;
  const above = await ownerChain(cdp, parent.sessionId, frames);
  if (!above) return null;
  try {
    const { backendNodeId } = await cdp.send(
      "DOM.getFrameOwner", { frameId: root.frameId }, parent.sessionId,
    );
    const { model } = await cdp.send("DOM.getBoxModel", { backendNodeId }, parent.sessionId);
    if (!isTranslation(model.border, model.width, model.height)) return null;
    const offset = above.at(-1)?.content ?? { x: 0, y: 0 };
    const content = { x: offset.x + model.content[0], y: offset.y + model.content[1] };
    return [...above, { sessionId: parent.sessionId, backendNodeId, offset, content }];
  } catch {
    return null;
  }
}
