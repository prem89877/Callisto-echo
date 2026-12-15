import type { CdpConnection, CdpPayload } from "../cdp/connection.ts";
import type { ContentKind, TextSegment } from "../context/provenance.ts";
import { redactUrl } from "../errors.ts";
import { capturedRoot, readHook, type HookHandle } from "../shadow/registry.ts";
import type { ElementRef, FrameReport, ShadowRecord } from "../types.ts";

const ELEMENT = 1;
const TEXT = 3;
const INTERACTIVE = new Set(["a", "button", "input", "select", "textarea", "summary", "option"]);
const SKIP_TEXT = new Set(["script", "style", "noscript", "textarea"]);
const LABEL_ATTRS = ["aria-label", "title", "alt", "placeholder"];
const MAX_ELEMENTS = 500;
const MAX_TEXT = 100_000;

export interface Inspection {
  frames: FrameReport[];
  elements: ElementRef[];
  shadowRoots: ShadowRecord[];
  segments: TextSegment[];
  /** frameId -> the document's own origin ("null" when opaque or unreadable). */
  origins: Map<string, string>;
  mainFrameId: string;
  limitations: string[];
  truncated: boolean;
  title: string;
}

export const emptyInspection = (): Inspection => ({
  frames: [], elements: [], shadowRoots: [], segments: [], origins: new Map(), mainFrameId: "", limitations: [], truncated: false, title: "",
});

export function attributes(node: CdpPayload): Record<string, string> {
  const flat: string[] = node.attributes ?? [];
  const out: Record<string, string> = Object.create(null);
  for (let i = 0; i < flat.length; i += 2) out[flat[i]] = flat[i + 1];
  return out;
}

export function isInteractive(tag: string, attrs: Record<string, string>): boolean {
  if (tag === "input" && attrs.type === "hidden") return false;
  return (
    INTERACTIVE.has(tag) ||
    "onclick" in attrs ||
    "tabindex" in attrs ||
    (attrs.contenteditable !== undefined && attrs.contenteditable !== "false") ||
    /^(button|link|checkbox|radio|tab|menuitem|textbox|combobox|switch|option)$/.test(attrs.role ?? "")
  );
}

/** CDP-first document read, filling any truncated subtrees with DOM.describeNode. */
async function readDocument(cdp: CdpConnection, sessionId: string, out: Inspection) {
  let root: CdpPayload;
  try {
    ({ root } = await cdp.send("DOM.getDocument", { depth: -1, pierce: true }, sessionId));
  } catch {
    // Very deep documents can exceed CDP serialization limits.
    out.limitations.push("Full DOM.getDocument failed; subtrees were fetched incrementally");
    ({ root } = await cdp.send("DOM.getDocument", { depth: 1, pierce: true }, sessionId));
  }
  let budget = 200;
  const queue: CdpPayload[] = [root];
  while (queue.length) {
    const node = queue.pop();
    if (node.childNodeCount > 0 && !node.children) {
      if (budget-- > 0) {
        try {
          const described = await cdp.send(
            "DOM.describeNode",
            { backendNodeId: node.backendNodeId, depth: 50, pierce: true },
            sessionId,
          );
          Object.assign(node, {
            children: described.node.children,
            shadowRoots: described.node.shadowRoots ?? node.shadowRoots,
          });
        } catch {
          out.truncated = true;
        }
      } else out.truncated = true;
    }
    for (const child of node.children ?? []) queue.push(child);
    for (const shadow of node.shadowRoots ?? []) queue.push(shadow);
    if (node.contentDocument) queue.push(node.contentDocument);
  }
  return root;
}

async function resolve(cdp: CdpConnection, sessionId: string, backendNodeId: number) {
  const { object } = await cdp.send(
    "DOM.resolveNode",
    { backendNodeId, objectGroup: "neia" },
    sessionId,
  );
  return object.objectId as string;
}

async function accessibility(cdp: CdpConnection, sessionId: string, frameId: string) {
  const map = new Map<number, { role: string; name: string }>();
  try {
    const { nodes } = await cdp.send("Accessibility.getFullAXTree", { frameId }, sessionId);
    for (const node of nodes) {
      if (node.ignored || node.backendDOMNodeId === undefined) continue;
      map.set(node.backendDOMNodeId, {
        role: String(node.role?.value ?? ""),
        name: String(node.name?.value ?? ""),
      });
    }
    return { map, nodes: nodes as CdpPayload[], status: "ok" as const };
  } catch {
    return { map, nodes: [] as CdpPayload[], status: "unavailable" as const };
  }
}

/**
 * Read from an isolated world so page script cannot spoof it. Covers inherited (about:blank,
 * srcdoc) and opaque (sandboxed, data:) origins, which a URL alone gets wrong.
 */
async function frameOrigin(cdp: CdpConnection, sessionId: string, frameId: string) {
  try {
    const { executionContextId } = await cdp.send(
      "Page.createIsolatedWorld", { frameId, worldName: "neia-origin" }, sessionId,
    );
    const { result } = await cdp.send(
      "Runtime.evaluate",
      { expression: "self.origin", contextId: executionContextId, returnByValue: true },
      sessionId,
    );
    return typeof result.value === "string" ? result.value : "null";
  } catch {
    return "null";
  }
}

/** Captured-reference fallback for a root CDP detected but did not serialize. */
async function readCaptured(cdp: CdpConnection, sessionId: string, rootId: string) {
  try {
    const { result } = await cdp.send(
      "Runtime.callFunctionOn",
      {
        objectId: rootId,
        returnByValue: true,
        functionDeclaration: `function () {
          return Array.from(this.querySelectorAll("*")).slice(0, 200)
            .filter((e) => !/^(SCRIPT|STYLE|TEXTAREA)$/.test(e.tagName))
            .map((e) => Array.from(e.childNodes).filter((n) => n.nodeType === 3)
              .map((n) => n.data.trim()).join(" ")).filter(Boolean);
        }`,
      },
      sessionId,
    );
    return result.value as string[];
  } catch {
    return undefined;
  }
}

export interface InspectOptions {
  /** Raw CDP data for each document, so the context engine needs no second extraction. */
  onDocument?: (data: {
    document: CdpPayload;
    frameId: string;
    axNodes: CdpPayload[];
    hook: FrameReport["hook"];
  }) => void;
}

/** Inspects every document reachable from one CDP session (page or out-of-process iframe). */
export async function inspectSession(
  cdp: CdpConnection,
  sessionId: string,
  targetId: string,
  out: Inspection = emptyInspection(),
  options: InspectOptions = {},
): Promise<Inspection> {
  const root = await readDocument(cdp, sessionId, out);
  const { frameTree } = await cdp.send("Page.getFrameTree", {}, sessionId);
  out.mainFrameId ||= frameTree.frame.id;
  let textSize = out.segments.reduce((sum, s) => sum + s.text.length, 0);
  const addText = (value: string, frameId: string, kind: ContentKind = "visible_text") => {
    const text = value.trim();
    if (!text) return;
    if (textSize + text.length > MAX_TEXT) out.truncated = true;
    else {
      out.segments.push({ frameId, kind, text });
      textSize += text.length;
    }
  };

  const walkDocument = async (document: CdpPayload, frameId: string) => {
    let hook: HookHandle = { report: { status: "unavailable", captured: 0, failures: 0 } };
    try {
      hook = await readHook(cdp, sessionId, await resolve(cdp, sessionId, document.backendNodeId));
    } catch {
      /* reported as unavailable */
    }
    const ax = await accessibility(cdp, sessionId, frameId);
    out.origins.set(frameId, await frameOrigin(cdp, sessionId, frameId));
    out.frames.push({
      frameId,
      url: redactUrl(document.documentURL ?? ""),
      hook: hook.report,
      accessibility: ax.status,
    });

    const shadow = async (host: CdpPayload, sr: CdpPayload) => {
      const record: ShadowRecord = {
        hostBackendNodeId: host.backendNodeId,
        hostTag: host.localName,
        frameId,
        mode: sr.shadowRootType,
        states: [],
        descendantCount: sr.childNodeCount ?? sr.children?.length ?? 0,
      };
      const serialized = sr.children !== undefined || sr.childNodeCount === 0;
      if (serialized) record.states.push("cdp_serialized");
      let rootId: string | undefined;
      if (hook.vaultId) {
        try {
          const hostId = await resolve(cdp, sessionId, host.backendNodeId);
          rootId = await capturedRoot(cdp, sessionId, hook.vaultId, hostId);
          if (rootId) {
            record.states.push("js_reference_captured");
            const { node } = await cdp.send("DOM.describeNode", { objectId: rootId }, sessionId);
            if (node.backendNodeId !== sr.backendNodeId) record.referenceMismatch = true;
          }
        } catch {
          record.states.push("uncertain");
        }
      }
      if (!rootId) {
        const status = hook.report.status;
        record.hookMiss =
          status === "installed" ? "declarative_or_prehook" : `hook_${status}`;
      }
      if (!serialized) {
        const texts = rootId && !record.referenceMismatch
          ? await readCaptured(cdp, sessionId, rootId)
          : undefined;
        if (texts) texts.forEach((t) => addText(t, frameId));
        else record.states.push("detected_not_inspectable");
      }
      out.shadowRoots.push(record);
    };

    const walk = async (node: CdpPayload, depth: number, closed: boolean) => {
      if (node.nodeType === TEXT) return addText(node.nodeValue ?? "", frameId);
      if (node.nodeType === ELEMENT) {
        const tag: string = node.localName;
        const attrs = attributes(node);
        for (const name of LABEL_ATTRS) {
          if (attrs[name]) addText(attrs[name], frameId, "dom_attribute");
        }
        if (isInteractive(tag, attrs)) {
          if (out.elements.length >= MAX_ELEMENTS) out.truncated = true;
          else {
            const info = ax.map.get(node.backendNodeId);
            // Never fall back to `value`: it may hold credentials or typed input.
            const fallback = LABEL_ATTRS.map((a) => attrs[a]).find(Boolean) ?? "";
            out.elements.push({
              ref: `${targetId}:${node.backendNodeId}`,
              frameId,
              tag,
              role: info?.role || attrs.role || "",
              name: (info?.name || fallback).slice(0, 200),
              shadowDepth: depth,
              inClosedShadow: closed,
            });
          }
        }
        if (tag === "title" && !out.title && depth === 0 && frameId === out.mainFrameId) {
          out.title = node.children?.[0]?.nodeValue ?? "";
        }
        if (node.contentDocument) {
          await walkDocument(node.contentDocument, node.frameId ?? node.contentDocument.frameId);
        }
        if (SKIP_TEXT.has(tag)) return;
      }
      for (const sr of node.shadowRoots ?? []) {
        if (sr.shadowRootType === "user-agent") continue;
        await shadow(node, sr);
        for (const child of sr.children ?? []) {
          await walk(child, depth + 1, closed || sr.shadowRootType === "closed");
        }
      }
      for (const child of node.children ?? []) await walk(child, depth, closed);
    };
    await walk(document, 0, false);
    options.onDocument?.({ document, frameId, axNodes: ax.nodes, hook: hook.report });
  };

  try {
    await walkDocument(root, frameTree.frame.id);
  } finally {
    await cdp.send("Runtime.releaseObjectGroup", { objectGroup: "neia" }, sessionId).catch(() => {});
  }
  return out;
}
