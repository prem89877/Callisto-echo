/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { describe, it } from "node:test";
import { ActionEngine, type ActionOptions } from "../src/actions/engine.ts";
import type { ActionRequest } from "../src/actions/types.ts";
import { serve } from "../src/bridge/serve.ts";

const ORIGIN = "https://shop.test";
const TIMEOUTS = { capabilityMs: 60, approvalMs: 60, verifyMs: 60 };
const cap = (operation: string) => ({
  providerRef: "p", origin: ORIGIN, automation: "allowed", allowedOperations: [operation],
  restrictedOperations: [], requiredAuthentication: [], route: "browser", humanSteps: [],
  limitations: [], reviewStatus: "reviewed",
});

type Message = Record<string, any>;
type Upstream = (m: Message) => object | undefined;

/** Real serve() + real ActionEngine over fake streams and a fake CDP. */
async function start(python: Upstream, env: Record<string, string> = {}, timeouts = TIMEOUTS) {
  const input = new PassThrough();
  const output = new PassThrough();
  const sent: string[] = [];
  const events: Message[] = [];
  const asked: string[] = [];
  const replies = new Map<number, (m: Message) => void>();
  let built: ActionOptions = {};
  createInterface({ input: output }).on("line", (line) => {
    const m: Message = JSON.parse(line);
    if (typeof m.id === "number") return replies.get(m.id)?.(m);
    if (m.method === "audit.event") return void events.push(m.params.event);
    asked.push(m.method);
    const reply = python(m);
    if (reply) input.write(`${JSON.stringify({ id: m.id, ...reply })}\n`);
  });
  serve({
    input, output, env, timeouts,
    createSession: (options) => {
      built = options.actions!;
      const handlers = new Map<string, (p: unknown, s?: string) => void>();
      const cdp = {
        on: (e: string, h: (p: unknown, s?: string) => void) => void handlers.set(e, h),
        send: async (method: string) => {
          sent.push(method);
          return method === "Target.getTargetInfo" ? { targetInfo: { url: `${ORIGIN}/pay` } } : {};
        },
      };
      const element = {
        id: "M:1:7", frameId: "M", tag: "button", role: "button", name: "Pay now",
        context: {}, shadowHosts: [],
      };
      const engine = new ActionEngine(
        { navigate: async () => { sent.push("navigate"); } } as never, cdp as never,
        { family: () => [{ sessionId: "S1" }], page: () => ({ sessionId: "S1" }), pages: () => [],
          network: [], networkMark: 0 } as never,
        { current: () => null, capture: async () => ({ ir: { elements: [element] } }) } as never,
        options.actions,
      );
      const session = {
        state: "idle",
        actions: {
          execute: (r: ActionRequest) => {
            if (r.kind === "dialog") {
              handlers.get("Page.javascriptDialogOpening")!({ type: "confirm", message: "Pay?" }, "S1");
            }
            return engine.execute(r);
          },
        },
        start: async () => { session.state = "running"; },
        stop: async () => { session.state = "stopped"; },
      };
      return session as never;
    },
  });
  let id = 0;
  const call = (method: string, params: object) => new Promise<Message>((resolve) => {
    replies.set(++id, resolve);
    input.write(`${JSON.stringify({ id, method, params })}\n`);
  });
  await call("session.start", { userId: "u", profileId: "p" });
  const act = async (request: object) =>
    (await call("action.execute", { request: { targetId: "T1", ...request } })).result;
  return { call, act, sent, events, asked, built: () => built };
}

const navigate = { id: "n1", kind: "navigate", url: `${ORIGIN}/` };
const accept = { id: "d1", kind: "dialog", accept: true };
const handled = (sent: string[]) => sent.includes("Page.handleJavaScriptDialog");

function approver(receipt: object = {}, verify: object = { result: { valid: true } }): Upstream {
  return (m) => {
    if (m.method === "capability.request") return { result: cap(m.params.operation) };
    if (m.method === "aasf.verify") return verify;
    const r = m.params.request;
    return { result: {
      decision: "approved", approvalId: "a", requestId: r.requestId, policyVersion: "1",
      targetFingerprint: r.targetFingerprint, authorizationRef: "ref",
      expiresAt: "2099-01-01T00:00:00Z", ...receipt,
    } };
  };
}

describe("bridge CIMS port", () => {
  it("allows when Python returns a reviewed decision, and forwards audit events", async () => {
    const h = await start(approver());
    const r = await h.act(navigate);
    assert.equal(r.failure, null, JSON.stringify(r.failure));
    assert.ok(h.sent.includes("navigate"));
    assert.ok(h.events.some((e) => e.category === "capability" && e.outcome === "allowed"));
  });

  for (const [name, reply, reason] of [
    ["timeout", undefined, "CIMS_LOOKUP_TIMEOUT"],
    ["null decision", { result: null }, "CIMS_CAPABILITY_MISSING"],
    ["missing result", {}, "CIMS_LOOKUP_MALFORMED"],
    ["wrong shape", { result: { ...cap("navigate"), humanSteps: "otp" } }, "CIMS_LOOKUP_MALFORMED"],
    ["error reply", { error: { code: "CIMS_MANUAL_REQUIRED" } }, "CIMS_MANUAL_REQUIRED"],
    ["junk error code", { error: { code: "password=x" } }, "CIMS_LOOKUP_ERROR"],
  ] as const) {
    it(`denies on ${name}`, async () => {
      const h = await start(() => reply);
      const r = await h.act(navigate);
      assert.equal(r.failure?.code, "navigation_blocked");
      assert.ok(!h.sent.includes("navigate"));
      assert.equal(h.events.at(-1)?.reasonCode, reason);
    });
  }
});

describe("bridge AASF port", () => {
  it("dispatches only after request and upstream verification", async () => {
    const h = await start(approver());
    const r = await h.act(accept);
    assert.equal(r.failure, null, JSON.stringify(r.failure));
    assert.ok(handled(h.sent));
    assert.deepEqual(h.asked.filter((m) => m.startsWith("aasf")), ["aasf.request", "aasf.verify"]);
  });

  for (const [name, python, code] of [
    ["forged receipt (verify false)", approver({}, { result: { valid: false } }), "approval_denied"],
    ["truthy but not true verify", approver({}, { result: { valid: "yes" } }), "approval_denied"],
    ["verify error", approver({}, { error: { code: "AASF_APPROVAL_DENIED" } }), "approval_denied"],
    ["receipt for another target", approver({ targetFingerprint: "0".repeat(64) }), "approval_denied"],
    ["unknown decision", approver({ decision: "maybe" }), "approval_denied"],
    ["pending", approver({ decision: "pending" }), "approval_required"],
  ] as const) {
    it(`sends nothing on ${name}`, async () => {
      const h = await start(python);
      const r = await h.act(accept);
      assert.equal(r.failure?.code, code, JSON.stringify(r.failure));
      assert.ok(!handled(h.sent));
    });
  }

  it("keeps a pending request id resumable", async () => {
    let decision = "pending";
    const h = await start((m) => approver({ decision })(m));
    assert.equal((await h.act(accept)).failure?.code, "approval_required");
    decision = "approved";
    assert.equal((await h.act(accept)).failure, null);
  });

  it("denies when the approval request times out", async () => {
    const h = await start((m) => m.method === "capability.request"
      ? { result: cap(m.params.operation) } : undefined);
    assert.equal((await h.act(accept)).failure?.code, "approval_denied");
    assert.ok(!handled(h.sent));
  });

  it("denies everything pending when the session stops", async () => {
    let reached!: () => void;
    const waiting = new Promise<void>((resolve) => { reached = resolve; });
    const h = await start((m) => {
      if (m.method === "capability.request") return { result: cap(m.params.operation) };
      reached();
      return undefined;
    }, {}, { capabilityMs: 60_000, approvalMs: 4_000, verifyMs: 60_000 });
    const action = h.act(accept);
    await waiting;
    const stopped = performance.now();
    await h.call("session.stop", {});
    await action;
    assert.ok(performance.now() - stopped < 2_000, "denied by stop, not by the timeout");
    assert.equal((await action).failure?.code, "approval_denied");
    assert.ok(!handled(h.sent));
  });
});

describe("bridge dev flags", () => {
  it("default wires both ports and never the legacy path", async () => {
    const options = (await start(approver())).built();
    assert.ok(options.capabilities && options.aasf && options.audit);
    assert.equal(options.requireCapabilities, true);
    assert.ok(!options.approvals && !options.allowLegacyApprovals);
  });

  it("flags remove the ports only for the exact values", async () => {
    const dev = (await start(approver(), {
      NEIA_REQUIRE_CAPABILITIES: "0", NEIA_ALLOW_LEGACY_APPROVALS: "1",
    })).built();
    assert.ok(!dev.capabilities && !dev.aasf && dev.allowLegacyApprovals);
    const other = (await start(approver(), {
      NEIA_REQUIRE_CAPABILITIES: "false", NEIA_ALLOW_LEGACY_APPROVALS: "true",
    })).built();
    assert.ok(other.capabilities && other.aasf && !other.allowLegacyApprovals);
  });
});
