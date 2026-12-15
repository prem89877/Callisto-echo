/** Prompt 4 Task 2 product gates (fake CDP, no Chromium): hook trust, label/text, stale screenshot. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ActionEngine } from "../src/actions/engine.ts";
import type { ActionRequest } from "../src/actions/types.ts";
import { IR_VERSION, type ContextIR, type IRElement, type IRFrame } from "../src/context/ir.ts";

const element = (name: string, extra: Partial<IRElement> = {}): IRElement => ({
  id: "M:1:7", frameId: "M", generation: 1, backendNodeId: 7, tag: "button", role: "button", name,
  nameSource: "ax", description: null, placeholder: null, value: null, hasValue: false, states: {},
  context: {}, shadowHosts: [], inClosedShadow: false, bounds: null, visible: true,
  evidence: ["dom", "ax"], confidence: 1, ...extra,
});
const frame = (injection: IRFrame["injection"]): IRFrame => ({
  frameId: "M", parentFrameId: null, url: "http://x/", targetId: "T1", generation: 1,
  lifecycle: "ready", isOopif: false, injection, capability: "cdp_only", inspection: "ok",
});

function harness(ir: Partial<ContextIR>, el: IRElement, frameGeneration = 1) {
  const sent: string[] = [];
  const cdp = {
    on: () => {},
    send: async (method: string) => {
      sent.push(method);
      if (method === "Target.getTargetInfo") return { targetInfo: { url: "http://x/" } };
      if (method === "DOM.resolveNode") return { object: { objectId: "obj" } };
      if (method === "Runtime.callFunctionOn") {
        return { result: { value: {
          connected: true, visible: true, disabled: false, readOnly: false, editable: false,
          checkable: false, checked: false, type: "submit", autocomplete: "", inForm: false, submits: false,
        } } };
      }
      return {};
    },
  };
  const targets = {
    family: () => [{ sessionId: "S1", targetId: "T1" }],
    page: (id: string) => ({ targetId: id, sessionId: "S1" }),
    pages: () => [], network: [], networkMark: 0,
    frames: { get: () => ({ frameId: "M", sessionId: "S1", generation: frameGeneration, url: "http://x/" }) },
  };
  const full = {
    schemaVersion: IR_VERSION, documentId: "T1", revision: 1, page: { url: "", title: "" }, capturedAt: "",
    frames: [], elements: [el], shadowRoots: [], warnings: [], reconciliation: "complete",
    truncated: false, timings: { extractMs: 0 }, provenance: [], ...ir,
  };
  const context = { current: () => null, capture: async () => ({ ir: full }) };
  const session = { navigate: async () => {}, newTab: async () => "T2", activateTab: async () => {}, closeTab: async () => {} };
  const engine = new ActionEngine(session as never, cdp as never, targets as never, context as never,
    { allowPrivateHosts: true, requireCapabilities: false, detectChallenges: false });
  let n = 0;
  const act = (extra: object = {}) => engine.execute(
    { id: `g${++n}`, targetId: "T1", kind: "click", target: { query: { name: el.name } }, ...extra } as ActionRequest);
  return { act, sent };
}
const noInput = (sent: string[]) => assert.ok(!sent.some((m) => m.startsWith("Input.")), sent.join(","));

describe("DOM / accessible name mismatch gate", () => {
  const warning = (elementId: string | null) =>
    ({ code: "label_text_mismatch" as const, frameId: "M", elementId, detail: "" });

  it("refuses for clarification and dispatches nothing", async () => {
    const h = harness({ warnings: [warning("M:1:7")] }, element("Transfer funds"));
    const r = await h.act();
    assert.equal(r.failure?.code, "dom_ax_mismatch");
    assert.equal(r.dispatched, false);
    assert.equal(r.escalate, "clarify");
    assert.equal(r.retrySafe, false);
    assert.equal(r.candidates.length, 1);
    assert.equal(r.attempts, 1);
    noInput(h.sent);
  });

  it("is about this element only", async () => {
    const h = harness({ warnings: [warning("M:1:99")] }, element("Refresh"));
    assert.notEqual((await h.act()).failure?.code, "dom_ax_mismatch");
  });
});

describe("untrusted hook gate", () => {
  for (const injection of ["tampered", "after_load"] as const) {
    it(`refuses closed-shadow and consequential actions when the hook is ${injection}`, async () => {
      const shadow = harness({ frames: [frame(injection)] }, element("Hidden", { inClosedShadow: true, shadowHosts: [3] }));
      const a = await shadow.act();
      assert.equal(a.failure?.code, "injection_failed");
      assert.equal(a.dispatched, false);
      noInput(shadow.sent);

      const plain = harness({ frames: [frame(injection)] }, element("Dangerous action"));
      const b = await plain.act({ consequential: true });
      assert.equal(b.failure?.code, "injection_failed"); // not approval_required
      assert.equal(b.dispatched, false);
      noInput(plain.sent);
    });

    it(`does not refuse an ordinary action when the hook is ${injection}`, async () => {
      const h = harness({ frames: [frame(injection)] }, element("Safe action"));
      assert.notEqual((await h.act()).failure?.code, "injection_failed");
    });
  }

  it("does not refuse when the hook is verified", async () => {
    const h = harness({ frames: [frame("pre_script_verified")] }, element("Hidden", { inClosedShadow: true, shadowHosts: [3] }));
    assert.notEqual((await h.act()).failure?.code, "injection_failed");
  });
});

describe("stale screenshot gate", () => {
  const ref = (extra: Partial<{ elementId: string; frameId: string; generation: number; takenAt: string }> = {}) =>
    ({ elementId: "M:1:7", frameId: "M", generation: 1, takenAt: new Date().toISOString(), ...extra });

  it("accepts a current screenshot of the same element", async () => {
    const h = harness({}, element("Screenshot target"));
    assert.notEqual((await h.act({ visualEvidence: ref() })).failure?.code, "stale_reference");
  });

  for (const [name, evidence, generation] of [
    ["a new document", ref(), 2],
    ["an older screenshot", ref({ takenAt: new Date(Date.now() - 5_000).toISOString() }), 1],
    ["a different element", ref({ elementId: "M:1:8" }), 1],
  ] as const) {
    it(`refuses ${name} before anything is dispatched`, async () => {
      const h = harness({}, element("Screenshot target"), generation);
      const r = await h.act({ visualEvidence: evidence });
      assert.equal(r.failure?.code, "stale_reference");
      assert.equal(r.dispatched, false);
      assert.equal(r.attempts, 1);
      noInput(h.sent);
    });
  }
});
