import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { CdpConnection, type CdpTransport } from "../src/cdp/connection.ts";
import { axInfo } from "../src/context/accessibility.ts";
import { applyDelta, diffContext } from "../src/context/diff.ts";
import { labelMismatch } from "../src/context/extract.ts";
import { isTranslation, quadBounds } from "../src/context/geometry.ts";
import { DELTA_VERSION, IR_VERSION, type ContextIR, type IRElement } from "../src/context/ir.ts";
import { selectContext } from "../src/context/select.ts";
import { isFresh } from "../src/context/visual.ts";
import { FrameManager } from "../src/frames/manager.ts";

const manager = () => {
  let message: (m: string) => void = () => {};
  const transport: CdpTransport = { send: () => {}, onMessage: (h) => (message = h), onClose: () => {} };
  const frames = new FrameManager(new CdpConnection(transport));
  const emit = (method: string, params: object, sessionId: string) =>
    message(JSON.stringify({ method, params, sessionId }));
  const attach = (sessionId: string, targetId: string, type: string, waiting: boolean) => {
    frames.sessionAttached({ sessionId, targetId, type, waitingForDebugger: waiting });
    frames.registered(sessionId, true);
  };
  return { frames, emit, attach };
};
const doc = (id: string, loaderId: string, parentId?: string) =>
  ({ frame: { id, loaderId, parentId, url: "https://a.test/?t=1" } });

describe("frame manager", () => {
  it("never reports pre-script injection for an existing OOPIF", () => {
    const { frames, emit, attach } = manager();
    attach("s2", "F", "iframe", false);
    frames.seed("s2", doc("F", "L1", "M"));
    frames.verifyHook("F", "installed");
    assert.equal(frames.get("F")!.injection, "after_load");
    assert.equal(frames.get("F")!.capability, "cdp_only");
    // The next document in the same target does run after registration.
    emit("Page.frameNavigated", doc("F", "L2", "M"), "s2");
    assert.equal(frames.get("F")!.injection, "registered_unverified");
    frames.verifyHook("F", "installed");
    assert.equal(frames.get("F")!.injection, "pre_script_verified");
    assert.equal(frames.get("F")!.url, "https://a.test/");
  });

  it("keeps identity across a process swap and drops removed subtrees", () => {
    const { frames, emit, attach } = manager();
    attach("s1", "M", "page", true);
    emit("Page.frameNavigated", doc("M", "L0"), "s1");
    emit("Page.frameAttached", { frameId: "F", parentFrameId: "M" }, "s1");
    emit("Page.frameNavigated", doc("F", "L1", "M"), "s1");
    emit("Runtime.executionContextCreated",
      { context: { id: 7, auxData: { frameId: "F", isDefault: true } } }, "s1");
    assert.equal(frames.get("F")!.executionContextId, 7);
    attach("s2", "F", "iframe", true);
    emit("Page.frameDetached", { frameId: "F", reason: "swap" }, "s1");
    emit("Page.frameNavigated", doc("F", "L2", "M"), "s2");
    const swapped = frames.get("F")!;
    assert.deepEqual([swapped.sessionId, swapped.generation, swapped.isOopif, swapped.executionContextId],
      ["s2", 2, true, undefined]);
    emit("Page.frameAttached", { frameId: "G", parentFrameId: "F" }, "s2");
    emit("Page.frameDetached", { frameId: "F", reason: "remove" }, "s1");
    assert.equal(frames.get("F"), undefined);
    assert.equal(frames.get("G"), undefined);
    // A re-used id never repeats a generation.
    emit("Page.frameNavigated", doc("F", "L3", "M"), "s1");
    assert.ok(frames.get("F")!.generation > 2);
  });

  it("marks failed registration and removes frames with their session", () => {
    const { frames, emit } = manager();
    frames.sessionAttached({ sessionId: "s", targetId: "T", type: "iframe", waitingForDebugger: true });
    frames.registered("s", false);
    emit("Page.frameNavigated", doc("T", "L"), "s");
    assert.equal(frames.get("T")!.injection, "failed");
    frames.sessionDetached("s");
    assert.equal(frames.get("T"), undefined);
  });
});

const element = (id: string, name: string, frameId = "M"): IRElement => ({
  id, frameId, generation: 1, backendNodeId: Number(id.split(":")[2]), tag: "button", role: "button",
  name, nameSource: "ax", description: null, placeholder: null, value: null, hasValue: false,
  states: {}, context: {}, shadowHosts: [], inClosedShadow: false, bounds: null, visible: true,
  evidence: ["dom", "ax"], confidence: 0.8,
});
const frame = (frameId: string, parentFrameId: string | null): ContextIR["frames"][number] => ({
  frameId, parentFrameId, url: "", targetId: "T", generation: 1, lifecycle: "ready",
  isOopif: !!parentFrameId, injection: "pre_script_verified", capability: "full", inspection: "ok",
});
const ir = (revision: number, elements: IRElement[]): ContextIR => ({
  schemaVersion: IR_VERSION, documentId: "T", revision, page: { url: "", title: "" },
  capturedAt: "2026-01-01T00:00:00.000Z", frames: [frame("M", null), frame("F", "M")], elements,
  shadowRoots: [], warnings: [], reconciliation: "complete", truncated: false,
  timings: { extractMs: 1 }, provenance: [],
});

describe("IR, deltas and selection", () => {
  const a = element("M:1:1", "Save");
  const b = element("F:1:2", "Save", "F");

  it("sends only changes and rejects revision gaps", () => {
    const before = ir(1, [a, b]);
    const after = ir(2, [a, { ...b, name: "Saved" }, element("M:1:3", "New")]);
    const delta = diffContext(before, after);
    assert.deepEqual(delta.upsertedElements.map((e) => e.name), ["Saved", "New"]);
    assert.equal(delta.upsertedFrames.length, 0);
    assert.equal(delta.warnings, null);
    assert.deepEqual(applyDelta(before, delta).elements, after.elements);
    assert.throws(() => applyDelta(ir(5, []), delta), /does not match/);
  });

  it("flags duplicate names across frames as ambiguous and keeps frame ancestry", () => {
    const picked = selectContext(ir(1, [a, b]), "save");
    assert.equal(picked.ambiguous, true);
    assert.deepEqual(picked.ir.frames.map((f) => f.frameId), ["M", "F"]);
  });

  it("matches the JSON schemas", () => {
    const schema = (name: string) =>
      JSON.parse(readFileSync(new URL(`../contracts/${name}.schema.json`, import.meta.url), "utf8"));
    const full = schema("context-ir");
    const delta = schema("context-delta");
    assert.equal(full.properties.schemaVersion.pattern, "^neia\\.context-ir/1\\.\\d+$");
    assert.ok(IR_VERSION.startsWith("neia.context-ir/1."));
    assert.ok(DELTA_VERSION.startsWith("neia.context-delta/1."));
    assert.deepEqual(Object.keys(ir(1, [])).sort(), [...full.required].sort());
    assert.deepEqual(Object.keys(a).sort(), [...full.$defs.element.required].sort());
    assert.deepEqual(Object.keys(frame("M", null)).sort(), [...full.$defs.frame.required].sort());
    assert.deepEqual(Object.keys(diffContext(ir(1, []), ir(2, []))).sort(), [...delta.required].sort());
  });
});

describe("accessibility, geometry and evidence", () => {
  it("never copies typed values", () => {
    const text = axInfo({ role: { value: "textbox" }, value: { value: "secret" }, name: { value: "Pin" },
      properties: [{ name: "required", value: { value: true } }] });
    assert.deepEqual([text.value, text.hasValue, text.states.required], [null, true, true]);
    assert.equal(axInfo({ role: { value: "slider" }, value: { value: 40 } }).value, "40");
  });

  it("detects label-in-name mismatches", () => {
    assert.ok(labelMismatch("Close", "Delete account"));
    assert.ok(!labelMismatch("Delete account permanently", "Delete account"));
    assert.ok(!labelMismatch("Menu", "☰"));
  });

  it("offsets quads and rejects rotated or scaled frames", () => {
    assert.deepEqual(quadBounds([0, 0, 10, 0, 10, 5, 0, 5], { x: 3, y: 4 }),
      { x: 3, y: 4, width: 10, height: 5 });
    assert.ok(isTranslation([1, 1, 11, 1, 11, 6, 1, 6], 10, 5));
    assert.ok(!isTranslation([0, 0, 20, 0, 20, 10, 0, 10], 10, 5));
    assert.ok(!isTranslation([0, 0, 7, 7, 4, 10, -3, 3], 10, 5));
  });

  it("treats old or cross-document screenshots as stale", () => {
    const { frames, emit, attach } = manager();
    attach("s", "M", "page", true);
    emit("Page.frameNavigated", doc("M", "L1"), "s");
    const shot = { frameId: "M", generation: 1, takenAt: new Date().toISOString() };
    assert.ok(isFresh(shot, frames));
    assert.ok(!isFresh({ ...shot, takenAt: "2000-01-01T00:00:00Z" }, frames));
    emit("Page.frameNavigated", doc("M", "L2"), "s");
    assert.ok(!isFresh(shot, frames));
  });
});
