/**
 * Pure walk over one CDP DOM document: finds interactive elements and only the context
 * needed to tell them apart. No page-wide relationship graph is built.
 */
import type { CdpPayload } from "../cdp/connection.ts";
import { attributes, isInteractive } from "../perception/inspect.ts";
import type { ElementContext } from "./ir.ts";

const PRICE = /(?:₹|\$|€|£|¥|\bRs\.?|\bINR|\bUSD)\s?\d[\d,]*(?:\.\d+)?/;
const SKIP = new Set(["script", "style", "noscript", "textarea"]);
const HEADING = /^h[1-6]$/;

export interface Candidate {
  node: CdpPayload;
  tag: string;
  attrs: Record<string, string>;
  /** Visible-ish descendant text (buttons, links). */
  text: string;
  context: ElementContext;
  shadowHosts: number[];
  inClosedShadow: boolean;
}

export interface DocumentWalk {
  candidates: Candidate[];
  /** iframe frameIds owned by this document (same-process and out-of-process). */
  childFrames: string[];
}

const children = (node: CdpPayload): CdpPayload[] => [
  ...(node.shadowRoots ?? []).filter((r: CdpPayload) => r.shadowRootType !== "user-agent"),
  ...(node.children ?? []),
];

export function textOf(node: CdpPayload, limit = 80): string {
  let text = "";
  const visit = (n: CdpPayload) => {
    if (text.length >= limit) return;
    if (n.nodeType === 3) {
      const value = String(n.nodeValue ?? "").trim();
      if (value) text += `${text ? " " : ""}${value}`;
    } else if (!SKIP.has(n.localName) && (n === node || n.localName !== "select")) {
      children(n).forEach(visit);
    }
  };
  visit(node);
  return text.slice(0, limit);
}

function find(node: CdpPayload, match: (n: CdpPayload) => boolean): CdpPayload | undefined {
  for (const child of children(node)) {
    if (child.nodeType === 1 && match(child)) return child;
    const found = find(child, match);
    if (found) return found;
  }
  return undefined;
}

/** A heading found inside one of these does not describe what follows it. */
const CONTAINERS = new Set(["form", "dialog", "section", "article", "li", "nav", "aside"]);
const CARD_HINT = /(^|[\s_-])(product|card)([\s_-]|$)/i;

function productCard(node: CdpPayload): ElementContext["card"] {
  const attrs = attributes(node);
  const typed = /Product/.test(attrs.itemtype ?? "");
  const hinted =
    typed ||
    node.localName === "article" ||
    node.localName === "li" ||
    CARD_HINT.test(`${attrs.class ?? ""} ${attrs["data-testid"] ?? ""}`);
  if (!hinted) return undefined;
  const price = PRICE.exec(textOf(node, 600))?.[0];
  if (!price && !typed) return undefined;
  const title = find(
    node,
    (n) => HEADING.test(n.localName) || attributes(n).itemprop === "name",
  );
  return { title: title && textOf(title), price };
}

function cellContext(cell: CdpPayload, row: CdpPayload, table: CdpPayload): ElementContext["cell"] {
  const cells = (r: CdpPayload) =>
    (r.children ?? []).filter((c: CdpPayload) => c.localName === "td" || c.localName === "th");
  const own = cells(row);
  const index = own.indexOf(cell);
  const rowHeader = own.find((c: CdpPayload) => c.localName === "th") ?? own[0];
  const firstRow = find(table, (n) => n.localName === "tr");
  const column = firstRow && firstRow !== row ? cells(firstRow)[index] : undefined;
  // colspan/rowspan are not resolved.
  return {
    row: rowHeader && rowHeader !== cell ? textOf(rowHeader) : undefined,
    column: column && textOf(column),
  };
}

export function walkDocument(document: CdpPayload): DocumentWalk {
  const out: DocumentWalk = { candidates: [], childFrames: [] };
  const cards = new Map<CdpPayload, ElementContext["card"] | null>();
  let heading = "";

  // `scope` is a tree scope (document or shadow root): ids do not cross it.
  const walkScope = (
    scope: CdpPayload,
    ancestors: CdpPayload[],
    hosts: number[],
    closed: boolean,
  ) => {
    const byId = new Map<string, CdpPayload>();
    const labelFor = new Map<string, CdpPayload>();
    const index = (n: CdpPayload) => {
      if (n.nodeType === 1) {
        const attrs = attributes(n);
        if (attrs.id) byId.set(attrs.id, n);
        if (n.localName === "label" && attrs.for) labelFor.set(attrs.for, n);
      }
      (n.children ?? []).forEach(index);
    };
    index(scope);

    const named = (n: CdpPayload): string => {
      const attrs = attributes(n);
      const referenced = attrs["aria-labelledby"]?.split(/\s+/)
        .map((id) => byId.get(id)).filter(Boolean).map((x) => textOf(x)).join(" ");
      const title = find(n, (c) => HEADING.test(c.localName) || c.localName === "legend");
      return (attrs["aria-label"] || referenced || (title && textOf(title)) || attrs.name
        || attrs.id || n.localName).slice(0, 80);
    };

    const context = (node: CdpPayload, attrs: Record<string, string>, chain: CdpPayload[]) => {
      const result: ElementContext = {};
      const wrapping = chain.findLast((a) => a.localName === "label");
      const label = (attrs.id && labelFor.get(attrs.id)) || wrapping;
      if (label) result.label = textOf(label);
      if (heading) result.heading = heading;
      let cell: CdpPayload | undefined;
      let row: CdpPayload | undefined;
      let table: CdpPayload | undefined;
      for (let i = chain.length - 1; i >= 0; i--) {
        const a = chain[i];
        if (a.nodeType !== 1) continue;
        const tag: string = a.localName;
        const role = attributes(a).role ?? "";
        if (!result.form && (tag === "form" || role === "form")) result.form = named(a);
        if (!result.dialog && (tag === "dialog" || /^(alert)?dialog$/.test(role))) {
          result.dialog = named(a);
        }
        if (!result.navigation && (tag === "nav" || /^(navigation|menu|menubar)$/.test(role))) {
          result.navigation = named(a);
        }
        if (!result.card) {
          let card = cards.get(a);
          if (card === undefined) cards.set(a, (card = productCard(a) ?? null));
          if (card) result.card = card;
        }
        if (!cell && (tag === "td" || tag === "th")) cell = a;
        if (cell && !row && tag === "tr") row = a;
        if (row && !table && tag === "table") table = a;
      }
      if (cell && row && table) result.cell = cellContext(cell, row, table);
      return result;
    };

    const visit = (node: CdpPayload, chain: CdpPayload[]) => {
      const outer = heading;
      const contained = node.nodeType === 1
        && (CONTAINERS.has(node.localName) || CARD_HINT.test(attributes(node).class ?? ""));
      if (node.nodeType === 1) {
        const tag: string = node.localName;
        const attrs = attributes(node);
        if (HEADING.test(tag) || attrs.role === "heading") heading = textOf(node);
        if (isInteractive(tag, attrs)) {
          out.candidates.push({
            node,
            tag,
            attrs,
            text: tag === "textarea" || tag === "select" || attrs.contenteditable !== undefined
              ? ""
              : textOf(node),
            context: context(node, attrs, chain),
            shadowHosts: hosts,
            inClosedShadow: closed,
          });
        }
        // Each frame document is walked separately from its own onDocument call.
        if ((tag === "iframe" || tag === "frame") && node.frameId) {
          out.childFrames.push(node.frameId);
        }
        if (SKIP.has(tag)) return;
      }
      const next = [...chain, node];
      for (const root of node.shadowRoots ?? []) {
        if (root.shadowRootType === "user-agent") continue;
        walkScope(root, next, [...hosts, node.backendNodeId],
          closed || root.shadowRootType === "closed");
      }
      for (const child of node.children ?? []) visit(child, next);
      if (contained) heading = outer;
    };
    // A shadow root is visited here; a document node is too (it has no shadowRoots).
    visit(scope, ancestors);
  };

  walkScope(document, [], [], false);
  return out;
}
