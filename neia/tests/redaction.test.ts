/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
/** Task 5: fake secrets must not appear on any output path; failure classes; session audit. */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { describe, it } from "node:test";
import { ActionEngine, type ActionOptions } from "../src/actions/engine.ts";
import { SECURITY_CLASSES, securityClassOf } from "../src/actions/recovery.ts";
import type { ActionRequest } from "../src/actions/types.ts";
import { serve } from "../src/bridge/serve.ts";
import { NeiaError } from "../src/errors.ts";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";
import {
  auditEvent, classifySecurityFailure, emitAudit, redactSensitive, type SecurityAuditEvent,
} from "../src/security.ts";

const ORIGIN = "https://shop.test";
const SECRETS = ["hunter2-fake", "918273", "abc.def-fakebearer", "4111 1111 1111 1111", "sidvalue-fake"];
const TEXT = "password is hunter2-fake; OTP: 918273; Bearer abc.def-fakebearer; "
  + "card 4111 1111 1111 1111\nCookie: sid=sidvalue-fake";

const clean = (label: string, value: unknown) => {
  const out = JSON.stringify(value);
  for (const secret of SECRETS) assert.ok(!out.includes(secret), `${label} leaked ${secret}: ${out}`);
};

function engine(options: ActionOptions, names = ["Pay"]) {
  const handlers = new Map<string, (p: any, s?: string) => void>();
  const cdp = {
    on: (e: string, h: (p: any, s?: string) => void) => void handlers.set(e, h),
    send: async (m: string) => (m === "Target.getTargetInfo" ? { targetInfo: { url: `${ORIGIN}/p` } } : {}),
  };
  const elements = names.map((name, i) => ({
    id: `M:1:${i}`, frameId: "M", tag: "button", role: "button", name, context: { heading: TEXT },
    shadowHosts: [], visible: true, states: {},
  }));
  const built = new ActionEngine(
    { navigate: async () => { throw new NeiaError("CDP_ERROR", TEXT); } } as never, cdp as never,
    { family: () => [{ sessionId: "S1" }], page: () => ({ sessionId: "S1" }), pages: () => [],
      network: [], networkMark: 0 } as never,
    { current: () => null, capture: async () => ({ ir: { elements, warnings: [], frames: [] } }) } as never,
    { detectChallenges: false, ...options },
  );
  const dialog = () => handlers.get("Page.javascriptDialogOpening")!({ type: "alert", message: TEXT }, "S1");
  return { engine: built, dialog };
}

describe("redaction on every output path", () => {
  it("redacts the fake secrets in free text", () => clean("redactSensitive", redactSensitive(TEXT)));

  it("redacts dialog evidence and failure text", async () => {
    const h = engine({ requireCapabilities: false });
    h.dialog();
    const result = await h.engine.execute(
      { id: "a", targetId: "T1", kind: "wait", expect: { type: "url", includes: "x" } } as ActionRequest);
    assert.equal(result.failure?.code, "unexpected_dialog");
    assert.ok(result.evidence.jsDialog?.message.includes("[REDACTED]"));
    clean("result", result);
  });

  it("redacts a browser error message and candidates", async () => {
    const failed = await engine({ requireCapabilities: false, allowPrivateHosts: true }).engine.execute(
      { id: "b", targetId: "T1", kind: "navigate", url: `${ORIGIN}/x` } as ActionRequest);
    assert.ok(failed.failure);
    clean("failure", failed);
    const ambiguous = await engine({ requireCapabilities: false }, ["Pay", "Pay"]).engine.execute(
      { id: "c", targetId: "T1", kind: "click", target: { query: { name: "Pay" } } } as ActionRequest);
    assert.equal(ambiguous.failure?.code, "ambiguous_target", JSON.stringify(ambiguous.failure));
    assert.equal(ambiguous.candidates.length, 2);
    clean("candidates", ambiguous);
  });

  it("redacts audit events", () => clean("audit",
    auditEvent("session", "failed", "X", "c1", { details: { note: TEXT } })));

  it("redacts bridge error lines and handoff notices", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const lines: any[] = [];
    let got = () => {};
    createInterface({ input: output }).on("line", (l) => { lines.push(JSON.parse(l)); got(); });
    const next = (count: number) => new Promise<void>((done) => {
      got = () => void (lines.length >= count && done());
      got();
    });
    serve({
      input, output, env: {},
      createSession: (options) => ({
        state: "running",
        start: async () => options.onHandoff!({
          type: "handoff.begin", correlationId: "r1", step: "otp", state: "waiting_for_human",
          page: { origin: ORIGIN, title: TEXT, url: `${ORIGIN}/v` },
        }),
        stop: async () => {},
        newTab: async () => { throw new NeiaError("CDP_ERROR", TEXT); },
      }) as never,
    });
    input.write(`${JSON.stringify({ id: 1, method: "session.start", params: { userId: "u", profileId: "p" } })}\n`);
    await next(2);
    input.write(`${JSON.stringify({ id: 2, method: "tab.new", params: {} })}\n`);
    await next(3);
    assert.equal(lines.at(-1).error.code, "CDP_ERROR");
    clean("bridge", lines);
    input.end();
  });
});

describe("failure security classes", () => {
  it("classes every failure code and agrees with classifySecurityFailure", () => {
    for (const [code, value] of Object.entries(SECURITY_CLASSES)) {
      assert.ok(["block", "human", "retry", "record"].includes(value), code);
    }
    for (const [securityCode, code] of [
      ["CIMS_MANUAL_REQUIRED", "navigation_blocked"], ["AASF_APPROVAL_DENIED", "approval_denied"],
      ["AASF_APPROVAL_PENDING", "approval_required"],
    ] as const) assert.equal(classifySecurityFailure(securityCode), SECURITY_CLASSES[code]);
    assert.equal(securityClassOf("navigation_blocked", false, "CIMS_HUMAN_STEP_REQUIRED"), "human");
    assert.equal(securityClassOf("timeout", false), "retry");
    assert.equal(securityClassOf("timeout", true), "record");
  });

  it("puts the class on the action result", async () => {
    const result = await engine({}).engine.execute(
      { id: "d", targetId: "T1", kind: "navigate", url: `${ORIGIN}/x` } as ActionRequest);
    assert.equal(result.failure?.securityClass, "block");
  });
});

describe("session audit", () => {
  it("records a locked profile and a failed launch without paths or ids", async () => {
    const root = mkdtempSync(join(tmpdir(), "neia-audit-"));
    const events: SecurityAuditEvent[] = [];
    const profiles = new ProfileManager(root);
    const session = () => new BrowserSession({
      userId: "u1", profileId: "p1", profiles, executablePath: join(root, "no-chrome"),
      actions: { audit: { write: async (e) => void events.push(e) } },
    });
    await assert.rejects(session().start());
    assert.deepEqual(events.map((e) => e.reasonCode), ["PROFILE_OPENED", "SESSION_START_FAILED"]);
    const lease = profiles.acquire("u1", "p1");
    await assert.rejects(session().start(), { code: "PROFILE_LOCKED" });
    lease.release();
    assert.equal(events.at(-1)?.reasonCode, "PROFILE_LOCKED");
    assert.ok(events.every((e) => e.category === "session"));
    assert.ok(!JSON.stringify(events).includes(root));
    rmSync(root, { recursive: true, force: true });
  });

  it("never lets a broken sink throw", () => {
    emitAudit({ write: () => { throw new Error("sync"); } }, "session", "allowed", "X", "c");
    emitAudit({ write: () => Promise.reject(new Error("async")) }, "session", "allowed", "X", "c");
  });
});
