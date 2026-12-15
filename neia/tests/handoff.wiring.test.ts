/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
/** Gate epoch and handoff bridge messages; no Chromium needed. */
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { describe, it } from "node:test";
import { ActionEngine } from "../src/actions/engine.ts";
import { serve } from "../src/bridge/serve.ts";
import { ActionGate } from "../src/infra/handoff.ts";
import { SecurityBoundaryError } from "../src/security.ts";

describe("handoff wiring", () => {
  it("voids an action if a handoff opened and closed while it was waiting", async () => {
    const gate = new ActionGate();
    let navigated = 0;
    const engine = new ActionEngine(
      { navigate: async () => { navigated += 1; } } as never,
      { on: () => () => {}, send: async () => ({ targetInfo: { url: "https://shop.test/" } }) } as never,
      { family: () => [], page: () => ({ sessionId: "S" }), pages: () => [], network: [], networkMark: 0 } as never,
      {} as never,
      { gate, requireCapabilities: true, capabilities: { resolve: async (origin, operation) => {
        gate.close();
        gate.open();
        return { providerRef: "p", origin, automation: "allowed", route: "browser", reviewStatus: "reviewed",
          allowedOperations: [operation], restrictedOperations: [], requiredAuthentication: [],
          humanSteps: [], limitations: [] };
      } } },
    );
    const result = await engine.execute(
      { id: "1", targetId: "T", kind: "navigate", url: "https://shop.test/a" });
    assert.equal(result.failure?.code, "human_step_required");
    assert.equal(result.dispatched, false);
    assert.equal(navigated, 0);
  });

  it("passes handoff messages over the bridge and accepts no user value or unknown step", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const calls: unknown[][] = [];
    let notify: (n: unknown) => void = () => {};
    const messages: any[] = [];
    createInterface({ input: output }).on("line", (line) => messages.push(JSON.parse(line)));
    serve({
      input, output, env: {},
      createSession: (options) => {
        notify = options.onHandoff as never;
        const session = {
          state: "idle",
          start: async () => { session.state = "running"; },
          stop: async () => {},
          handoff: {
            begin: async (...args: unknown[]) => {
              calls.push(args);
              notify({ type: "handoff.begin", correlationId: args[1] });
            },
            complete: async (...args: unknown[]) => {
              calls.push(args);
              throw new SecurityBoundaryError("HANDOFF_NOT_WAITING");
            },
          },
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
    await send(2, "handoff.begin", { step: "otp", requestId: "r", otp: "123456" });
    assert.deepEqual(calls[0], ["otp", "r"]);
    assert.ok(messages.some((m) => m.method === "handoff.notice"));
    assert.equal((await send(3, "handoff.begin", { step: "other", requestId: "r" })).error.code, "INVALID_PARAMS");
    assert.equal((await send(4, "handoff.complete", { otp: "123456" })).error.code, "HANDOFF_NOT_WAITING");
    assert.deepEqual(calls[1], []);
  });
});
