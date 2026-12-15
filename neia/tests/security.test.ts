import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { ActionEngine, type ActionOptions } from "../src/actions/engine.ts";
import type { ActionRequest } from "../src/actions/types.ts";
import type { IRElement } from "../src/context/ir.ts";
import {
  assertCapability,
  auditEvent,
  classifySecurityFailure,
  LocalBrowserHandoff,
  obtainAASFApproval,
  provenanceFor,
  redactSensitive,
  targetFingerprint,
  toAISLSignal,
  type AASFApprovalReceipt,
  type AASFApprovalRequest,
  type CIMSOperationCapability,
  type HumanHandoffPort,
  type SecurityAuditEvent,
} from "../src/security.ts";

describe("NEIA security contracts", () => {
  it("marks browser evidence untrusted, keeps web-content taint, and flags opaque origins", () => {
    const p = provenanceFor({
      sourceId: "s1",
      origin: "https://shop.test/path",
      frameId: "f2",
      capturedAt: "2026-01-01T00:00:00Z",
      contentKind: "accessibility",
    });
    assert.equal(p.origin, "https://shop.test");
    assert.equal(p.trust, "untrusted");
    assert.deepEqual(toAISLSignal("s1", [p]).provenance[0].taint, ["web-content"]);

    const customTaint = provenanceFor({
      sourceId: "s2",
      origin: "file:///etc/passwd",
      frameId: "f3",
      capturedAt: "2026-01-01T00:00:00Z",
      contentKind: "document",
      taint: [],
    });
    assert.equal(customTaint.origin, "null");
    assert.deepEqual(customTaint.taint, ["web-content", "opaque-origin"]);
  });

  it("fails closed on missing, unreviewed, manual, api-only, and restricted CIMS decisions", () => {
    assert.throws(() => assertCapability(null, "https://shop.test", "book"), { code: "CIMS_CAPABILITY_MISSING" });
    const base = {
      providerRef: "cims:shop",
      origin: "https://shop.test",
      automation: "allowed" as const,
      allowedOperations: ["inspect"],
      restrictedOperations: [],
      requiredAuthentication: [],
      route: "browser" as const,
      humanSteps: [],
      limitations: [],
      reviewStatus: "reviewed" as const,
    };
    assert.equal(assertCapability(base, "HTTPS://Shop.Test:443/page", "inspect"), base);
    assert.throws(() => assertCapability({ ...base, reviewStatus: "pending" }, base.origin, "inspect"), { code: "CIMS_REVIEW_REQUIRED" });
    assert.throws(() => assertCapability(base, base.origin, "book"), { code: "CIMS_OPERATION_BLOCKED" });
    assert.throws(() => assertCapability({ ...base, route: "manual" }, base.origin, "inspect"), { code: "CIMS_MANUAL_REQUIRED" });
    assert.throws(() => assertCapability({ ...base, route: "api" }, base.origin, "inspect"), { code: "CIMS_ROUTE_NOT_BROWSER" });
    assert.throws(() => assertCapability(base, base.origin, "inspect", "api"), { code: "CIMS_ROUTE_NOT_API" });
    assert.throws(() => assertCapability(base, "file:///etc/passwd", "inspect"), { code: "CIMS_REVIEW_REQUIRED" });
  });

  it("accepts only verified, timezone-aware, unexpired AASF receipts bound to the exact action", async () => {
    const request = {
      requestId: "r1",
      action: "pay",
      origin: "https://shop.test",
      risk: "critical" as const,
      targetFingerprint: await targetFingerprint("https://shop.test", "pay", "checkout-1"),
      summary: "Pay",
    };
    const validReceipt = {
      decision: "approved" as const,
      approvalId: "a1",
      requestId: "r1",
      policyVersion: "v1",
      expiresAt: new Date(Date.now() + 60000).toISOString(),
      targetFingerprint: request.targetFingerprint,
      authorizationRef: "aasf:receipt-1",
    };
    const port = {
      requestApproval: async () => validReceipt,
      verifyReceipt: async () => true,
    };

    assert.equal((await obtainAASFApproval(port, request)).authorizationRef, "aasf:receipt-1");
    await assert.rejects(obtainAASFApproval({ ...port, verifyReceipt: async () => false }, request), { code: "AASF_APPROVAL_DENIED" });
    await assert.rejects(
      obtainAASFApproval({ ...port, requestApproval: async () => ({ ...validReceipt, expiresAt: "invalid-dateZ" }) }, request),
      { code: "AASF_RECEIPT_INVALID" },
    );
    await assert.rejects(
      obtainAASFApproval({ ...port, requestApproval: async () => ({ ...validReceipt, expiresAt: "2026-12-31T00:00:00" }) }, request),
      { code: "AASF_RECEIPT_INVALID" },
    );
    await assert.rejects(
      obtainAASFApproval({ ...port, requestApproval: async () => ({ ...validReceipt, expiresAt: "2026-12-31Z" }) }, request),
      { code: "AASF_RECEIPT_INVALID" },
    );
    await assert.rejects(
      obtainAASFApproval(port, { ...request, requestId: "" }),
      { code: "AASF_RECEIPT_MISMATCH" },
    );
    await assert.rejects(
      obtainAASFApproval({ ...port, requestApproval: async () => ({ ...validReceipt, expiresAt: new Date(Date.now() - 1000).toISOString() }) }, request),
      { code: "AASF_APPROVAL_EXPIRED" },
    );
  });

  it("pauses, verifies, reinspects and resumes the local browser", async () => {
    const calls: string[] = [];
    const port: HumanHandoffPort = {
      pause: async () => { calls.push("pause"); },
      presentState: async () => ({ origin: "https://shop.test", title: "Verify", url: "https://shop.test/verify" }),
      verify: async () => { calls.push("verify"); return true; },
      reinspect: async () => { calls.push("reinspect"); },
      revalidateIntent: async () => { calls.push("revalidate"); return true; },
      resume: async () => { calls.push("resume"); },
    };
    const handoff = new LocalBrowserHandoff(port);
    await handoff.begin("otp", "c1");
    assert.equal(handoff.state, "waiting_for_human");
    await handoff.complete();
    assert.equal(handoff.state, "resumed");
    assert.deepEqual(calls, ["pause", "verify", "reinspect", "revalidate", "resume"]);
  });

  it("redacts secrets safely, normalizes audit events, and classifies security failures accurately", () => {
    const circular: Record<string, unknown> = { password: "secret", shipping: "Pune", opinion: "ok", atmPin: "1234" };
    circular.self = circular;
    const redacted = redactSensitive(circular) as Record<string, unknown>;
    assert.equal(redacted.password, "[REDACTED]");
    assert.equal(redacted.atmPin, "[REDACTED]");
    assert.equal(redacted.shipping, "Pune");
    assert.equal(redacted.opinion, "ok");
    assert.equal(redacted.self, "[CIRCULAR]");

    assert.deepEqual(redactSensitive({ password: "secret", label: "Bearer abc.def", city: "Pune" }), {
      password: "[REDACTED]",
      label: "[REDACTED]",
      city: "Pune",
    });

    const ev = auditEvent("capability", "blocked", "CIMS_REVIEW_REQUIRED", "corr-1", {
      origin: "https://user:pass@Shop.Test/checkout?token=abc",
      details: { token: "secret", city: "Pune" } as unknown as Record<string, string>,
    });
    assert.equal(ev.origin, "https://shop.test");
    assert.deepEqual(ev.details, { token: "[REDACTED]", city: "Pune" });

    assert.equal(classifySecurityFailure("CIMS_OPERATION_BLOCKED"), "block");
    assert.equal(classifySecurityFailure("CIMS_HUMAN_STEP_REQUIRED"), "human");
    assert.equal(classifySecurityFailure("AASF_APPROVAL_PENDING"), "human");
    assert.equal(classifySecurityFailure("HUMAN_STEP_UNVERIFIED"), "human");
    assert.equal(classifySecurityFailure("CDP_CLOSED"), "retry");
  });
});

/* ------------------------------------------------------------------------------------------ */
/* Redaction                                                                                    */
/* ------------------------------------------------------------------------------------------ */

describe("redaction", () => {
  it("keeps usage metrics, pin codes and bare numbers", () => {
    assert.deepEqual(
      redactSensitive({ tokenCount: 1200, inputTokens: 5, outputTokens: 7, maxTokens: 9, latencyMs: 40, pincode: "560001", ts: 123456, footprint: "x" }),
      { tokenCount: 1200, inputTokens: 5, outputTokens: 7, maxTokens: 9, latencyMs: 40, pincode: "560001", ts: 123456, footprint: "x" },
    );
  });

  it("redacts credentials by key name", () => {
    const keys = ["password", "newPassword", "otp", "userOtp", "oneTimeCode", "cookie", "Set-Cookie", "authorization",
      "cvv", "cvc", "upiPin", "atm_pin", "pin", "apiKey", "x-api-key", "authToken", "access_token", "refreshToken",
      "sessionToken", "csrfToken", "token", "sessionId", "jwt", "cardNumber", "card_number", "privateKey"];
    for (const key of keys) {
      assert.equal((redactSensitive({ [key]: "value-1" }) as Record<string, unknown>)[key], "[REDACTED]", key);
    }
  });

  it("redacts secret-looking values in free text only in context", () => {
    const text = redactSensitive("Your OTP is 123456. Bearer abc.def password=hunter2 pin: 4321") as string;
    assert.ok(!/123456|abc\.def|hunter2|4321/.test(text), text);
    assert.equal(redactSensitive("order 123456 shipped"), "order 123456 shipped");
    assert.equal((redactSensitive({ code: "482913" }) as Record<string, unknown>).code, "[REDACTED]");
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdEFGH";
    assert.equal(redactSensitive(`see ${jwt}`), "see [REDACTED]");
  });

  it("redacts Luhn-valid card numbers but not arbitrary digit runs", () => {
    assert.equal(redactSensitive("card 4111 1111 1111 1111 ok"), "card [REDACTED] ok");
    assert.equal(redactSensitive("ref 1234 5678 9012 3456"), "ref 1234 5678 9012 3456");
  });

  it("is safe for errors and circular structures", () => {
    const err = redactSensitive(new Error("login failed password=hunter2")) as { name: string; message: string };
    assert.equal(err.name, "Error");
    assert.ok(!err.message.includes("hunter2"));
    const loop: Record<string, unknown> = { a: 1 };
    loop.self = loop;
    assert.equal((redactSensitive(loop) as Record<string, unknown>).self, "[CIRCULAR]");
  });
});

/* ------------------------------------------------------------------------------------------ */
/* TS/Python CIMS parity                                                                       */
/* ------------------------------------------------------------------------------------------ */

describe("CIMS parity table", () => {
  const table = JSON.parse(readFileSync(new URL("./fixtures/cims-parity.json", import.meta.url), "utf8")) as {
    origin: string; base: Record<string, unknown>;
    cases: Array<{ name: string; capability?: null; set?: Record<string, unknown>; operation: string; requestOrigin?: string; expectedRoute?: "browser" | "api"; expected: string }>;
  };
  for (const c of table.cases) {
    it(c.name, () => {
      const capability = c.capability === null ? null : ({ ...table.base, ...(c.set ?? {}) } as unknown as CIMSOperationCapability);
      let code = "OK";
      try { assertCapability(capability, c.requestOrigin ?? table.origin, c.operation, c.expectedRoute ?? "browser"); }
      catch (error) { code = (error as { code: string }).code; }
      assert.equal(code, c.expected);
    });
  }
});

/* ------------------------------------------------------------------------------------------ */
/* Handoff                                                                                      */
/* ------------------------------------------------------------------------------------------ */

describe("local browser handoff guardrails", () => {
  const port = (over: Partial<HumanHandoffPort> = {}, calls: string[] = []): HumanHandoffPort => ({
    pause: async () => { calls.push("pause"); },
    presentState: async () => ({ origin: "https://shop.test", title: "Enter code 123456", url: "https://shop.test/verify?otp=123456" }),
    verify: async () => { calls.push("verify"); return true; },
    reinspect: async () => { calls.push("reinspect"); },
    revalidateIntent: async () => { calls.push("revalidate"); return true; },
    resume: async () => { calls.push("resume"); },
    ...over,
  });

  it("does not resume when the intended action no longer matches the page", async () => {
    const calls: string[] = [];
    const handoff = new LocalBrowserHandoff(port({ revalidateIntent: async () => { calls.push("revalidate"); return false; } }, calls));
    await handoff.begin("captcha", "c2");
    await assert.rejects(handoff.complete(), { code: "HUMAN_STEP_VERIFICATION_FAILED" });
    assert.equal(handoff.state, "failed");
    assert.ok(!calls.includes("resume"));
  });

  it("does not resume or reinspect when the human step is unverified", async () => {
    const calls: string[] = [];
    const handoff = new LocalBrowserHandoff(port({ verify: async () => false }, calls));
    await handoff.begin("otp", "c3");
    await assert.rejects(handoff.complete(), { code: "HUMAN_STEP_VERIFICATION_FAILED" });
    assert.deepEqual(calls, ["pause"]);
  });

  it("rejects a second handoff while one is active and a complete() without begin()", async () => {
    const handoff = new LocalBrowserHandoff(port());
    await assert.rejects(handoff.complete(), { code: "HANDOFF_NOT_WAITING" });
    await handoff.begin("otp", "c4");
    await assert.rejects(handoff.begin("otp", "c5"), { code: "HANDOFF_ALREADY_ACTIVE" });
  });

  it("never writes page title, URL query or secrets to the audit sink", async () => {
    const events: SecurityAuditEvent[] = [];
    const handoff = new LocalBrowserHandoff(port(), { write: async (e) => { events.push(e); } });
    await handoff.begin("otp", "c6");
    await handoff.complete();
    const serialized = JSON.stringify(events);
    assert.equal(events.length, 2);
    assert.ok(!serialized.includes("123456") && !serialized.includes("verify") && !serialized.includes("otp="), serialized);
    assert.equal(events[0].origin, "https://shop.test");
    assert.ok(events.every((e) => e.origin === undefined || e.origin === "https://shop.test"));
  });

  it("a failing audit sink never breaks the handoff", async () => {
    const handoff = new LocalBrowserHandoff(port(), { write: async () => { throw new Error("sink down"); } });
    await handoff.begin("otp", "c7");
    await handoff.complete();
    assert.equal(handoff.state, "resumed");
  });
});

/* ------------------------------------------------------------------------------------------ */
/* ActionEngine CIMS / AASF gates (fake CDP; no Chromium)                                      */
/* ------------------------------------------------------------------------------------------ */

const ORIGIN = "https://shop.test";
const base: CIMSOperationCapability = {
  providerRef: "cims:shop", origin: ORIGIN, automation: "allowed",
  allowedOperations: ["navigate", "new_tab", "dialog", "click"], restrictedOperations: [],
  requiredAuthentication: [], route: "browser", humanSteps: [], limitations: [], reviewStatus: "reviewed",
};
const element = (name: string, context: Record<string, unknown> = {}): IRElement => ({
  id: "M:1:7", frameId: "M", generation: 1, backendNodeId: 7, tag: "button", role: "button", name, nameSource: "ax",
  description: null, placeholder: null, value: null, hasValue: false, states: {}, context: context as never,
  shadowHosts: [], inClosedShadow: false, bounds: null, visible: true, evidence: ["dom", "ax"], confidence: 1,
});

function harness(options: ActionOptions, opts: { url?: string; redirectTo?: string; captured?: () => IRElement | undefined; captureDelayMs?: number } = {}) {
  const state = { url: opts.url ?? `${ORIGIN}/checkout` };
  const sent: string[] = [];
  const navigations: string[] = [];
  const closed: string[] = [];
  const activated: string[] = [];
  const handlers = new Map<string, (p: Record<string, unknown>, s?: string) => void>();
  const cdp = {
    on: (event: string, handler: (p: Record<string, unknown>, s?: string) => void) => { handlers.set(event, handler); },
    send: async (method: string) => {
      sent.push(method);
      if (method === "Target.getTargetInfo") return { targetInfo: { url: state.url } };
      return {};
    },
  };
  const session = {
    navigate: async (_t: string, url: string) => { navigations.push(url); state.url = url === "about:blank" ? url : (opts.redirectTo ?? url); },
    newTab: async () => "T2",
    activateTab: async (t: string) => { activated.push(t); },
    closeTab: async (t: string) => { closed.push(t); },
  };
  const targets = {
    family: () => [{ sessionId: "S1", targetId: "T1" }],
    page: (id: string) => ({ targetId: id, sessionId: "S1" }),
    pages: () => [], network: [], networkMark: 0,
  };
  const context = {
    current: () => null,
    capture: async () => {
      if (opts.captureDelayMs) await new Promise((r) => setTimeout(r, opts.captureDelayMs));
      const el = opts.captured ? opts.captured() : element("Pay now");
      return { ir: { elements: el ? [el] : [] } };
    },
  };
  const engine = new ActionEngine(session as never, cdp as never, targets as never, context as never, options);
  const openDialog = (type = "confirm", message = "Pay 4111 1111 1111 1111?") =>
    handlers.get("Page.javascriptDialogOpening")!({ type, message }, "S1");
  return { engine, state, sent, navigations, closed, activated, openDialog };
}

const nav = (url: string, id = "n1"): ActionRequest => ({ kind: "navigate", id, targetId: "T1", url } as ActionRequest);
const dialog = (accept: boolean, id = "d1"): ActionRequest => ({ kind: "dialog", id, targetId: "T1", accept } as ActionRequest);
const allow = (cap: Partial<CIMSOperationCapability> = {}) => ({ resolve: async () => ({ ...base, ...cap }) });

describe("ActionEngine CIMS gate", () => {
  it("blocks every website operation by default when no CIMS adapter is configured", async () => {
    const h = harness({ allowPrivateHosts: false });
    const r = await h.engine.execute(nav(`${ORIGIN}/`));
    assert.equal(r.failure?.code, "navigation_blocked");
    assert.equal(r.dispatched, false);
    assert.deepEqual(h.navigations, []);
  });

  it("allows navigation when CIMS authorizes it, and audits the decision without page data", async () => {
    const events: SecurityAuditEvent[] = [];
    const h = harness({ capabilities: allow(), audit: { write: async (e) => { events.push(e); } } });
    const r = await h.engine.execute(nav(`${ORIGIN}/`));
    assert.equal(r.failure, null, JSON.stringify(r.failure));
    assert.deepEqual(h.navigations, [`${ORIGIN}/`]);
    assert.ok(events.some((e) => e.category === "capability" && e.outcome === "allowed" && e.origin === ORIGIN));
  });

  for (const [name, cap] of [
    ["review pending", { reviewStatus: "pending" }],
    ["review expired", { reviewStatus: "expired" }],
    ["manual_only", { automation: "manual_only" }],
    ["prohibited", { automation: "prohibited" }],
    ["restricted", { automation: "restricted" }],
    ["unknown", { automation: "unknown" }],
    ["route is api", { route: "api" }],
    ["operation restricted", { restrictedOperations: ["navigate"] }],
    ["operation not allowed", { allowedOperations: ["click"] }],
    ["human step required", { humanSteps: ["captcha"] }],
  ] as Array<[string, Partial<CIMSOperationCapability>]>) {
    it(`blocks when CIMS says: ${name}`, async () => {
      const events: SecurityAuditEvent[] = [];
      const h = harness({ capabilities: allow(cap), audit: { write: async (e) => { events.push(e); } } });
      const r = await h.engine.execute(nav(`${ORIGIN}/`));
      assert.equal(r.failure?.code, "navigation_blocked");
      assert.deepEqual(h.navigations, []);
      assert.ok(events.some((e) => e.category === "capability" && e.outcome === "blocked"));
    });
  }

  it("blocks when the CIMS lookup itself fails or returns nothing", async () => {
    for (const resolve of [async () => null, async () => { throw new Error("cims down"); }]) {
      const h = harness({ capabilities: { resolve } });
      assert.equal((await h.engine.execute(nav(`${ORIGIN}/`))).failure?.code, "navigation_blocked");
    }
  });

  it("does not consult CIMS for local tab management", async () => {
    let lookups = 0;
    const h = harness({ capabilities: { resolve: async () => { lookups += 1; return null; } } });
    assert.equal((await h.engine.execute({ kind: "close_tab", id: "c1", targetId: "T1" } as ActionRequest)).failure, null);
    assert.equal((await h.engine.execute({ kind: "switch_tab", id: "c2", targetId: "T1" } as ActionRequest)).failure, null);
    assert.equal((await h.engine.execute({ kind: "new_tab", id: "c3", targetId: "T1" } as ActionRequest)).failure, null);
    assert.equal(lookups, 0);
  });

  it("blanks the tab when a redirect leaves the CIMS-reviewed origin", async () => {
    const asked: string[] = [];
    const h = harness({
      capabilities: { resolve: async (origin) => { asked.push(origin); return origin === ORIGIN ? { ...base } : null; } },
    }, { redirectTo: "https://evil.test/landing" });
    const r = await h.engine.execute(nav(`${ORIGIN}/`));
    assert.equal(r.failure?.code, "navigation_blocked");
    assert.deepEqual(asked, [ORIGIN, "https://evil.test"]);
    assert.equal(h.navigations.at(-1), "about:blank");
  });

  it("closes a new tab whose redirect destination CIMS does not authorize", async () => {
    const h = harness({
      capabilities: { resolve: async (origin) => (origin === ORIGIN ? { ...base } : null) },
    }, { redirectTo: "https://evil.test/landing" });
    const r = await h.engine.execute({ kind: "new_tab", id: "t9", targetId: "T1", url: `${ORIGIN}/` } as ActionRequest);
    assert.equal(r.failure?.code, "navigation_blocked");
    assert.deepEqual(h.closed, ["T2"]);
  });

  it("redacts secrets that browser errors might carry into failure text", async () => {
    const h = harness({ capabilities: allow() });
    // Force an engine-level failure whose message contains a secret.
    (h.engine as unknown as { perform: () => Promise<void> }).perform = async () => {
      throw new (await import("../src/actions/types.ts")).ActionFailure("invalid_request", "bad field password=hunter2");
    };
    const r = await h.engine.execute(nav(`${ORIGIN}/`));
    assert.ok(!JSON.stringify(r.failure).includes("hunter2"));
  });
});

describe("ActionEngine AASF approval gate", () => {
  const receiptFor = (req: AASFApprovalRequest, over: Partial<AASFApprovalReceipt> = {}): AASFApprovalReceipt => ({
    decision: "approved", approvalId: "a1", requestId: req.requestId, policyVersion: "v1",
    expiresAt: new Date(Date.now() + 60_000).toISOString(), targetFingerprint: req.targetFingerprint,
    authorizationRef: "aasf:r1", ...over,
  });
  const aasf = (over: (req: AASFApprovalRequest) => Partial<AASFApprovalReceipt> = () => ({}), verified = true) => {
    const requests: AASFApprovalRequest[] = [];
    return {
      requests,
      port: {
        requestApproval: async (req: AASFApprovalRequest) => { requests.push(req); return receiptFor(req, over(req)); },
        verifyReceipt: async () => verified,
      },
    };
  };
  const found = () => ({ element: element("Pay now"), how: "query", ir: {}, sessionId: "S1", objectId: "o1" });
  const result = () => ({ identity: { level: "high", reasons: [] }, timings: { captures: 0 }, dispatched: false }) as never;
  const clickReq = { kind: "click", id: "p1", targetId: "T1", consequential: true } as unknown as ActionRequest;
  const approve = (h: ReturnType<typeof harness>, r = result()) =>
    (h.engine as unknown as { approve: (a: unknown, b: unknown, c: unknown) => Promise<unknown> }).approve(clickReq, found(), r);

  it("accepts a valid receipt bound to the request and target, and sends a redacted summary", async () => {
    const a = aasf();
    const events: SecurityAuditEvent[] = [];
    const h = harness({ aasf: a.port, audit: { write: async (e) => { events.push(e); } } });
    await approve(h);
    assert.equal(a.requests.length, 1);
    assert.equal(a.requests[0].requestId, "p1");
    assert.equal(a.requests[0].origin, ORIGIN);
    assert.equal(a.requests[0].risk, "high");
    assert.match(a.requests[0].targetFingerprint, /^[0-9a-f]{64}$/);
    assert.ok(events.some((e) => e.category === "approval" && e.outcome === "allowed"));
  });

  it("fails closed without AASF: no port, or a legacy port that is not explicitly allowed", async () => {
    let asked = 0;
    const legacy = { request: async () => { asked += 1; return "approved" as const; } };
    for (const options of [{}, { approvals: legacy }]) {
      await assert.rejects(approve(harness(options)), { code: "approval_required" });
    }
    assert.equal(asked, 0);
  });

  it("the legacy port works only behind the explicit test-only flag", async () => {
    let summary = "";
    const h = harness({ allowLegacyApprovals: true, approvals: { request: async (s) => { summary = s; return "approved"; } } });
    await approve(h);
    assert.ok(summary.includes("Pay now"));
  });

  it("pending approval dispatches nothing and is resumable with the same request id", async () => {
    const a = aasf(() => ({ decision: "pending" }));
    const h = harness({ aasf: a.port });
    const r = result();
    await assert.rejects(approve(h, r), (e: { code: string; message: string }) => e.code === "approval_required" && /pending/.test(e.message));
    assert.equal((r as unknown as { dispatched: boolean }).dispatched, false);
    assert.ok(!h.sent.some((m) => m.startsWith("Input.")));
    const again = aasf();
    await approve(harness({ aasf: again.port }));
    assert.equal(again.requests[0].requestId, a.requests[0].requestId);
  });

  for (const [name, over, verified] of [
    ["denied", () => ({ decision: "denied" as const }), true],
    ["expired", () => ({ decision: "expired" as const }), true],
    ["receipt expiry in the past", () => ({ expiresAt: new Date(Date.now() - 1000).toISOString() }), true],
    ["request id mismatch", () => ({ requestId: "someone-else" }), true],
    ["fingerprint mismatch", () => ({ targetFingerprint: "0".repeat(64) }), true],
    ["missing authorization ref", () => ({ authorizationRef: "" }), true],
    ["forged receipt (verifyReceipt false)", () => ({}), false],
  ] as Array<[string, () => Partial<AASFApprovalReceipt>, boolean]>) {
    it(`rejects: ${name}`, async () => {
      await assert.rejects(approve(harness({ aasf: aasf(over, verified).port })), { code: "approval_denied" });
    });
  }

  it("treats an AASF port failure as a denial", async () => {
    const port = { requestApproval: async () => { throw new Error("aasf down"); }, verifyReceipt: async () => true };
    await assert.rejects(approve(harness({ aasf: port })), { code: "approval_denied" });
  });

  it("refuses to approve without an HTTP(S) origin", async () => {
    const h = harness({ aasf: aasf().port }, { url: "about:blank" });
    await assert.rejects(approve(h), { code: "approval_required" });
  });

  it("revalidates the page after approval: a changed target sends nothing", async () => {
    let calls = 0;
    const h = harness({ aasf: aasf().port }, { captured: () => (++calls > 0 ? element("Delete account") : undefined) });
    await assert.rejects(approve(h), { code: "layout_changed" });
  });

  it("rejects a receipt that expires while the page is being revalidated", async () => {
    const a = aasf(() => ({ expiresAt: new Date(Date.now() + 100).toISOString() }));
    const h = harness({ aasf: a.port }, { captureDelayMs: 300 });
    await assert.rejects(approve(h), { code: "approval_denied" });
  });
});

describe("ActionEngine consequential dialog (end to end with fakes)", () => {
  const aasfPort = (decision: AASFApprovalReceipt["decision"] = "approved") => {
    const seen: AASFApprovalRequest[] = [];
    return {
      seen,
      port: {
        requestApproval: async (req: AASFApprovalRequest): Promise<AASFApprovalReceipt> => {
          seen.push(req);
          return {
            decision, approvalId: "a", requestId: req.requestId, policyVersion: "v", targetFingerprint: req.targetFingerprint,
            expiresAt: new Date(Date.now() + 60_000).toISOString(), authorizationRef: "aasf:1",
          };
        },
        verifyReceipt: async () => true,
      },
    };
  };

  it("dispatches an approved dialog and redacts the dialog text sent to AASF", async () => {
    const a = aasfPort();
    const h = harness({ aasf: a.port, capabilities: allow() });
    h.openDialog();
    const r = await h.engine.execute(dialog(true));
    assert.equal(r.failure, null, JSON.stringify(r.failure));
    assert.equal(r.dispatched, true);
    assert.ok(h.sent.includes("Page.handleJavaScriptDialog"));
    assert.ok(!a.seen[0].summary.includes("4111"), a.seen[0].summary);
  });

  it("does not dispatch when approval is pending", async () => {
    const h = harness({ aasf: aasfPort("pending").port, capabilities: allow() });
    h.openDialog();
    const r = await h.engine.execute(dialog(true));
    assert.equal(r.failure?.code, "approval_required");
    assert.equal(r.escalate, "approve");
    assert.equal(r.dispatched, false);
    assert.ok(!h.sent.includes("Page.handleJavaScriptDialog"));
  });

  it("does not dispatch with only a legacy port", async () => {
    const h = harness({ approvals: { request: async () => "approved" }, capabilities: allow() });
    h.openDialog();
    const r = await h.engine.execute(dialog(true));
    assert.equal(r.failure?.code, "approval_required");
    assert.ok(!h.sent.includes("Page.handleJavaScriptDialog"));
  });

  it("re-checks CIMS after approval: a policy change during the wait blocks dispatch", async () => {
    let lookups = 0;
    const h = harness({
      aasf: aasfPort().port,
      capabilities: { resolve: async () => ({ ...base, ...(++lookups > 1 ? { automation: "manual_only" as const } : {}) }) },
    });
    h.openDialog();
    const r = await h.engine.execute(dialog(true));
    assert.equal(lookups, 2);
    assert.equal(r.failure?.code, "navigation_blocked");
    assert.ok(!h.sent.includes("Page.handleJavaScriptDialog"));
  });

  it("dismissing a dialog is not consequential and needs no approval", async () => {
    const h = harness({ capabilities: allow() });
    h.openDialog();
    const r = await h.engine.execute(dialog(false));
    assert.equal(r.failure, null, JSON.stringify(r.failure));
    assert.equal(r.consequential, false);
  });

  it("a failing audit sink never blocks or changes the outcome", async () => {
    const h = harness({ aasf: aasfPort().port, capabilities: allow(), audit: { write: async () => { throw new Error("sink down"); } } });
    h.openDialog();
    assert.equal((await h.engine.execute(dialog(true))).failure, null);
  });
});
