/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
/** CIMS human steps, auto-handoff and CSP inspection record. Fake CDP; no Chromium needed. */
import assert from "node:assert/strict";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import { describe, it } from "node:test";
import { ActionEngine, type ActionOptions } from "../src/actions/engine.ts";
import type { ActionRequest } from "../src/actions/types.ts";
import { serve } from "../src/bridge/serve.ts";
import { ActionGate } from "../src/infra/handoff.ts";
import {
  assertCapability, SecurityBoundaryError, type CIMSOperationCapability, type HumanStep,
  type SecurityAuditEvent,
} from "../src/security.ts";

const ORIGIN = "https://shop.test";
const cap = (humanSteps: HumanStep[]): CIMSOperationCapability => ({
  providerRef: "cims:shop", origin: ORIGIN, automation: "allowed", allowedOperations: ["navigate", "click"],
  restrictedOperations: [], requiredAuthentication: [], route: "browser", humanSteps, limitations: [],
  reviewStatus: "reviewed",
});
const nav = (id: string): ActionRequest =>
  ({ kind: "navigate", id, targetId: "T1", url: `${ORIGIN}/pay` }) as ActionRequest;

function harness(options: ActionOptions, inspected: string[] = []) {
  const state = { url: `${ORIGIN}/start` };
  const navigations: string[] = [];
  const cdp = {
    on: () => {},
    send: async (method: string) =>
      method === "Target.getTargetInfo" ? { targetInfo: { url: state.url } } : {},
  };
  const session = {
    navigate: async (_t: string, url: string) => { navigations.push(url); state.url = url; },
    newTab: async () => "T2", activateTab: async () => {}, closeTab: async () => {},
  };
  const targets = {
    family: () => [{ sessionId: "S1", targetId: "T1" }],
    page: (id: string) => ({ targetId: id, sessionId: "S1" }),
    pages: () => [], network: [], networkMark: 0,
    frames: { setInspection: (id: string, status: string) => void inspected.push(`${id}:${status}`), get: () => undefined },
  };
  const context = { current: () => null, capture: async () => ({ ir: { elements: [] } }) };
  const engine = new ActionEngine(session as never, cdp as never, targets as never, context as never,
    { detectChallenges: false, ...options });
  return { engine, navigations };
}

describe("assertCapability human steps", () => {
  it("reports the steps on the error and accepts them only when the engine says they were verified", () => {
    try {
      assertCapability(cap(["otp"]), ORIGIN, "navigate");
      assert.fail("must throw");
    } catch (error) {
      assert.ok(error instanceof SecurityBoundaryError);
      assert.equal(error.code, "CIMS_HUMAN_STEP_REQUIRED");
      assert.deepEqual(error.humanSteps, ["otp"]);
    }
    assert.ok(assertCapability(cap(["otp"]), ORIGIN, "navigate", "browser", { humanStepsDone: true }));
    // Done never overrides any other CIMS rule.
    assert.throws(() => assertCapability({ ...cap(["otp"]), automation: "manual_only" }, ORIGIN, "navigate",
      "browser", { humanStepsDone: true }), { code: "CIMS_MANUAL_REQUIRED" });
  });
});

describe("ActionGate verified steps", () => {
  it("counts only steps verified after the mark, and needs every listed step", () => {
    const gate = new ActionGate();
    gate.open("otp");
    const mark = gate.mark();
    assert.equal(gate.verifiedSince(mark, ["otp"]), false);
    gate.close(); gate.open();                       // reopened without a verified step
    assert.equal(gate.verifiedSince(mark, ["otp"]), false);
    gate.close(); gate.open("captcha");
    assert.equal(gate.verifiedSince(mark, ["otp"]), false);
    assert.equal(gate.verifiedSince(mark, ["captcha"]), true);
    assert.equal(gate.verifiedSince(mark, ["captcha", "otp"]), false);
    assert.equal(gate.verifiedSince(mark, []), false);
  });
});

describe("ActionEngine CIMS human steps", () => {
  it("stops with human_step_required, keeps the request for handoff, and dispatches nothing", async () => {
    const events: SecurityAuditEvent[] = [];
    const h = harness({
      gate: new ActionGate(), capabilities: { resolve: async () => cap(["otp"]) },
      audit: { write: async (e) => { events.push(e); } },
    });
    const r = await h.engine.execute(nav("a1"));
    assert.equal(r.failure?.code, "human_step_required");
    assert.equal(r.failure?.securityClass, "human");
    assert.equal(r.dispatched, false);
    assert.deepEqual(h.navigations, []);
    assert.equal(h.engine.blockedRequest("a1")?.step, "otp");
    assert.ok(events.some((e) => e.reasonCode === "CIMS_HUMAN_STEP_REQUIRED" && e.outcome === "blocked"));
  });

  it("proceeds only after a verified handoff for the same steps, which started after the block", async () => {
    const gate = new ActionGate();
    const h = harness({ gate, capabilities: { resolve: async () => cap(["otp"]) } });
    assert.equal((await h.engine.execute(nav("b1"))).failure?.code, "human_step_required");
    gate.close(); gate.open("captcha");               // the wrong step
    assert.equal((await h.engine.execute(nav("b2"))).failure?.code, "human_step_required");
    gate.close(); gate.open("otp");                   // verified OTP
    const ok = await h.engine.execute(nav("b3"));
    assert.equal(ok.failure, null, JSON.stringify(ok.failure));
    assert.deepEqual(h.navigations, [`${ORIGIN}/pay`]);
  });

  it("does not let a step verified before the block count", async () => {
    const gate = new ActionGate();
    gate.open("otp");
    const h = harness({ gate, capabilities: { resolve: async () => cap(["otp"]) } });
    assert.equal((await h.engine.execute(nav("c1"))).failure?.code, "human_step_required");
    assert.equal((await h.engine.execute(nav("c2"))).failure?.code, "human_step_required");
  });

  it("starts over when CIMS changes the required steps", async () => {
    const gate = new ActionGate();
    let steps: HumanStep[] = ["otp"];
    const h = harness({ gate, capabilities: { resolve: async () => cap(steps) } });
    await h.engine.execute(nav("d1"));
    gate.close(); gate.open("otp");
    steps = ["otp", "captcha"];
    assert.equal((await h.engine.execute(nav("d2"))).failure?.code, "human_step_required");
    gate.close(); gate.open("captcha");               // otp was verified before this block
    assert.equal((await h.engine.execute(nav("d3"))).failure?.code, "human_step_required");
  });

  it("stays a manual-route block for steps NEIA cannot verify, or without a gate", async () => {
    for (const [steps, gate] of [
      [["manual_review"], new ActionGate()], [["otp", "other"], new ActionGate()], [["otp"], undefined],
    ] as Array<[HumanStep[], ActionGate | undefined]>) {
      const h = harness({ ...(gate ? { gate } : {}), capabilities: { resolve: async () => cap(steps) } });
      const r = await h.engine.execute(nav("e1"));
      assert.equal(r.failure?.code, "navigation_blocked", steps.join());
      assert.deepEqual(h.navigations, []);
    }
  });
});

describe("CSP / failed probe is recorded as not inspectable", () => {
  it("marks the tab's frame failed and blocks with human_step_required", async () => {
    const inspected: string[] = [];
    const h = harness({ detectChallenges: true, capabilities: { resolve: async () => cap([]) } }, inspected);
    // The fake CDP answers Runtime.evaluate with {}, which is a malformed probe reply.
    const r = await h.engine.execute({ kind: "click", id: "f1", targetId: "T1", target: { query: { name: "Pay" } } } as ActionRequest);
    assert.equal(r.failure?.code, "human_step_required");
    assert.deepEqual(inspected, ["T1:failed"]);
  });
});

describe("bridge auto-handoff", () => {
  async function run(env: Record<string, string>, step: string | undefined) {
    const input = new PassThrough();
    const output = new PassThrough();
    const messages: any[] = [];
    const begun: unknown[][] = [];
    createInterface({ input: output }).on("line", (line) => messages.push(JSON.parse(line)));
    serve({
      input, output, env,
      createSession: () => {
        const session = {
          state: "idle", start: async () => { session.state = "running"; }, stop: async () => {},
          actions: {
            execute: async (r: ActionRequest) =>
              ({ requestId: r.id, failure: { code: "human_step_required", message: "x" } }),
            blockedRequest: () => (step ? { step } : undefined),
          },
          handoff: { begin: async (...a: unknown[]) => { begun.push(a); } },
        };
        return session as never;
      },
    });
    const send = async (id: number, method: string, params: object) => {
      input.write(`${JSON.stringify({ id, method, params })}\n`);
      for (;;) {
        const reply = messages.find((m) => m.id === id);
        if (reply) return reply;
        await new Promise((r) => setTimeout(r, 5));
      }
    };
    await send(1, "session.start", { userId: "u", profileId: "p" });
    const reply = await send(2, "action.execute", { request: { id: "r1", targetId: "T1", kind: "navigate", url: `${ORIGIN}/` } });
    return { reply, begun };
  }

  it("starts the local handoff itself when a human step blocked the request", async () => {
    const { reply, begun } = await run({}, "otp");
    assert.equal(reply.result.failure.code, "human_step_required");
    assert.deepEqual(begun, [["otp", "r1"]]);
  });
  it("does not start one without a step, for unknown steps, or when switched off", async () => {
    assert.deepEqual((await run({}, undefined)).begun, []);
    assert.deepEqual((await run({}, "manual_review")).begun, []);
    assert.deepEqual((await run({ NEIA_AUTO_HANDOFF: "0" }, "otp")).begun, []);
  });
});
