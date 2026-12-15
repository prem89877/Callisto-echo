/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { diffContext, applyDelta } from "../src/context/diff.ts";
import { elementSegments } from "../src/context/engine.ts";
import { wireText } from "../src/context/provenance.ts";
import { captureElement } from "../src/context/visual.ts";
import { buildSnapshot, toWire } from "../src/perception/context.ts";
import { emptyInspection, inspectSession } from "../src/perception/inspect.ts";

const el = (localName: string, id: number, extra: object = {}) =>
  ({ nodeType: 1, localName, backendNodeId: id, attributes: [], children: [], ...extra });
const txt = (nodeValue: string, id: number) => ({ nodeType: 3, nodeValue, backendNodeId: id });
const doc = (url: string, id: number, children: object[]) =>
  ({ nodeType: 9, documentURL: url, backendNodeId: id, children });

/** Main frame with a sandboxed child, a cross-origin child and a closed shadow root. */
const root = doc("https://shop.test/?token=1", 1, [
  el("div", 2, { attributes: ["aria-label", "Main label"], children: [txt("Main text", 3)] }),
  el("iframe", 4, { frameId: "BOX", contentDocument: doc("https://shop.test/box", 5, [
    el("title", 6, { children: [txt("Child title", 7)] }),
  ]) }),
  el("iframe", 8, { frameId: "ADS", contentDocument: doc("https://ads.test/x", 9, [
    el("p", 10, { children: [txt("Ad text", 11)] }),
  ]) }),
  el("div", 12, { shadowRoots: [{
    shadowRootType: "closed", backendNodeId: 13, children: [el("span", 14, { children: [txt("Shadow text", 15)] })],
  }] }),
]);
const ORIGINS: Record<string, string> = { MAIN: "https://shop.test", BOX: "null", ADS: "https://ads.test" };

const cdp = {
  send: async (method: string, params: any) => {
    if (method === "DOM.getDocument") return { root };
    if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "MAIN" } } };
    if (method === "Page.createIsolatedWorld") return { executionContextId: params.frameId };
    if (method === "Runtime.evaluate") return { result: { value: ORIGINS[params.contextId] } };
    throw new Error(`unsupported ${method}`);
  },
};

async function snapshot() {
  const inspection = await inspectSession(cdp as never, "S", "T", emptyInspection());
  const snap = buildSnapshot("src-1", "https://shop.test/", inspection);
  return { inspection, snap, wire: toWire(snap, inspection.segments) };
}

describe("provenance on extracted text", () => {
  it("covers every segment and keeps each frame's own origin", async () => {
    const { wire } = await snapshot();
    assert.equal(wire.raw_content, wire.segments.map((s) => s.text).join("\n"));
    const of = (text: string) => wire.provenance[wire.segments.find((s) => s.text === text)!.provenance];
    assert.deepEqual([of("Main text").frame_id, of("Main text").origin], ["MAIN", "https://shop.test"]);
    assert.equal(of("Main label").content_kind, "dom_attribute");
    assert.deepEqual([of("Ad text").frame_id, of("Ad text").origin], ["ADS", "https://ads.test"]);
    assert.deepEqual([of("Shadow text").frame_id, of("Shadow text").origin], ["MAIN", "https://shop.test"]);
    for (const p of wire.provenance) {
      assert.equal(p.trust, "untrusted");
      assert.ok(p.taint.includes("web-content") && p.source_id === "src-1" && p.captured_at);
    }
  });

  it("marks an opaque frame and never lets it inherit the parent origin", async () => {
    const { wire } = await snapshot();
    const box = wire.provenance.filter((p) => p.frame_id === "BOX");
    assert.ok(box.length && box.every((p) => p.origin === "null" && p.taint.includes("opaque-origin")));
  });

  it("does not take the page title from a child frame", async () => {
    assert.equal((await snapshot()).snap.title, "");
  });

  it("treats a frame whose origin cannot be read as opaque", async () => {
    const broken = { send: async (m: string, p: any) => {
      if (m === "Page.createIsolatedWorld") throw new Error("no");
      return cdp.send(m, p);
    } };
    const inspection = await inspectSession(broken as never, "S", "T", emptyInspection());
    assert.deepEqual([...inspection.origins.values()], ["null", "null", "null"]);
  });

  it("treats an unknown frame as opaque", () => {
    const { provenance } = wireText("s", [{ frameId: "?", kind: "visible_text", text: "x" }], new Map(), "t");
    assert.deepEqual(provenance[0].taint, ["web-content", "opaque-origin"]);
  });

  it("labels selected-element text by where the name came from", () => {
    const base = { frameId: "M", context: {}, name: "Go" };
    const kinds = (["ax", "attribute", "text"] as const).map(
      (nameSource) => elementSegments([{ ...base, nameSource } as never])[0].kind);
    assert.deepEqual(kinds, ["accessibility", "dom_attribute", "visible_text"]);
  });

  it("carries provenance through a delta", () => {
    const base = { documentId: "T", revision: 1, frames: [], elements: [], shadowRoots: [], warnings: [], provenance: [] };
    const after = { ...base, revision: 2, provenance: [{ frameId: "M" }] };
    assert.deepEqual(applyDelta(base as never, diffContext(base as never, after as never)).provenance, after.provenance);
  });

  it("taints screenshots as not covered by AISL text scanning", async () => {
    const frame = { frameId: "M", generation: 1, sessionId: "S" };
    const shot = {
      send: async (m: string) => {
        if (m === "DOM.describeNode") return { node: { localName: "button", backendNodeId: 7 } };
        if (m === "DOM.getContentQuads") return { quads: [[0, 0, 10, 0, 10, 10, 0, 10]] };
        if (m === "Page.getLayoutMetrics") {
          return { cssVisualViewport: { clientWidth: 100, clientHeight: 100, pageX: 0, pageY: 0 }, visualViewport: { clientWidth: 100 } };
        }
        if (m === "DOM.getNodeForLocation") return { backendNodeId: 7 };
        return { data: "AAAA" };
      },
    };
    const result = await captureElement(
      shot as never, { get: () => frame } as never, [frame] as never, "S",
      { id: "M:1:7", frameId: "M", generation: 1, backendNodeId: 7 } as never,
      { origin: "https://shop.test" },
    );
    assert.equal(result.status, "captured", JSON.stringify(result));
    assert.ok(result.status === "captured"
      && result.evidence.provenance.taint.includes("not-covered-by-aisl-text-scanning")
      && result.evidence.provenance.origin === "https://shop.test");
  });
});
