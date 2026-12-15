/** Re-inspects one referenced element instead of rebuilding the page representation. */
import { isDeepStrictEqual } from "node:util";
import type { CdpConnection } from "../cdp/connection.ts";
import type { FrameIdentity, FrameManager } from "../frames/manager.ts";
import { axInfo } from "./accessibility.ts";
import { ownerChain, quadBounds } from "./geometry.ts";
import { confidenceOf, type IRElement } from "./ir.ts";

export type ReferenceStatus = "current" | "changed" | "stale_document" | "missing";

export interface Reconciliation {
  status: ReferenceStatus;
  changes: ("role" | "name" | "states" | "visibility" | "layout")[];
  /** Refreshed element; null when the reference is invalid. */
  element: IRElement | null;
  /** False whenever the target could now mean something else. */
  safeToRetry: boolean;
  needsClarification: boolean;
}

const invalid = (status: ReferenceStatus): Reconciliation =>
  ({ status, changes: [], element: null, safeToRetry: false, needsClarification: true });

export async function reconcileElement(
  cdp: CdpConnection,
  frames: FrameManager,
  family: FrameIdentity[],
  previous: IRElement,
): Promise<Reconciliation> {
  const frame = frames.get(previous.frameId);
  if (!frame || frame.generation !== previous.generation) return invalid("stale_document");
  const { sessionId } = frame;
  const group = "neia-reconcile";
  try {
    const { object } = await cdp.send(
      "DOM.resolveNode",
      { backendNodeId: previous.backendNodeId, objectGroup: group },
      sessionId,
    );
    const { result } = await cdp.send("Runtime.callFunctionOn", {
      objectId: object.objectId,
      returnByValue: true,
      functionDeclaration: `function () {
        return { connected: this.isConnected,
          visible: this.checkVisibility({ visibilityProperty: true, opacityProperty: true }) };
      }`,
    }, sessionId);
    if (!result.value?.connected) return invalid("missing");

    const { nodes } = await cdp.send(
      "Accessibility.getPartialAXTree",
      { backendNodeId: previous.backendNodeId, fetchRelatives: false },
      sessionId,
    );
    const node = nodes.find((n: { backendDOMNodeId?: number; ignored?: boolean }) =>
      n.backendDOMNodeId === previous.backendNodeId && !n.ignored);
    const ax = node && axInfo(node);
    const element: IRElement = {
      ...previous,
      role: ax?.role || previous.role,
      // Without an AX name keep the DOM-derived one from the last extraction.
      name: ax?.name || (previous.nameSource === "ax" ? "" : previous.name),
      nameSource: ax?.name ? "ax" : previous.nameSource === "ax" ? "none" : previous.nameSource,
      states: ax?.states ?? {},
      visible: result.value.visible,
      bounds: null,
    };
    const chain = await ownerChain(cdp, sessionId, family);
    if (chain && element.visible) {
      try {
        const { quads } = await cdp.send(
          "DOM.getContentQuads", { backendNodeId: element.backendNodeId }, sessionId,
        );
        if (quads.length) element.bounds = quadBounds(quads[0], chain.at(-1)?.content);
      } catch {
        /* not rendered */
      }
    }
    element.confidence = confidenceOf(element);
    const changes: Reconciliation["changes"] = [];
    if (element.role !== previous.role) changes.push("role");
    if (element.name !== previous.name) changes.push("name");
    if (!isDeepStrictEqual(element.states, previous.states)) changes.push("states");
    if (element.visible !== previous.visible) changes.push("visibility");
    if (!isDeepStrictEqual(element.bounds, previous.bounds)) changes.push("layout");
    const identityChanged = changes.includes("role") || changes.includes("name");
    return {
      status: changes.length ? "changed" : "current",
      changes,
      element,
      safeToRetry: changes.every((c) => c === "layout") && element.visible !== false,
      needsClarification: identityChanged,
    };
  } catch {
    return invalid("missing");
  } finally {
    await cdp.send("Runtime.releaseObjectGroup", { objectGroup: group }, sessionId).catch(() => {});
  }
}
