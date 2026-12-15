/** Prompt 3 unit tests: resolution, confidence, policy, recovery, redaction. */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { summarizeNetwork } from "../src/actions/observe.ts";
import { isConsequential, isSensitiveField, navigationProblem } from "../src/actions/policy.ts";
import { classify, mayRetry } from "../src/actions/recovery.ts";
import { identityConfidence, resolveQuery } from "../src/actions/resolve.ts";
import { IR_VERSION, type ContextIR, type IRElement } from "../src/context/ir.ts";
import { NeiaError, redactPath } from "../src/errors.ts";

const element = (id: number, name: string, extra: Partial<IRElement> = {}): IRElement => ({
  id: `M:1:${id}`, frameId: "M", generation: 1, backendNodeId: id, tag: "button", role: "button",
  name, nameSource: "ax", description: null, placeholder: null, value: null, hasValue: false,
  states: {}, context: {}, shadowHosts: [], inClosedShadow: false, bounds: null, visible: true,
  evidence: ["dom", "ax"], confidence: 1, ...extra,
});
const ir = (elements: IRElement[], extra: Partial<ContextIR> = {}): ContextIR => ({
  schemaVersion: IR_VERSION, documentId: "T", revision: 1, page: { url: "", title: "" },
  capturedAt: "", frames: [], elements, shadowRoots: [], warnings: [],
  reconciliation: "complete", truncated: false, timings: { extractMs: 0 }, provenance: [], ...extra,
});
const failure = (code: string) => ({ code });

describe("resolution and disambiguation", () => {
  const cards = ir([
    element(1, "Buy", { context: { card: { title: "Blue" } } }),
    element(2, "Buy", { context: { card: { title: "Red" } } }),
  ]);

  it("never picks between equal matches", () => {
    assert.throws(() => resolveQuery(cards, { name: "buy" }), failure("ambiguous_target"));
  });

  it("uses context, explicit position, then the only usable match", () => {
    assert.equal(resolveQuery(cards, { name: "Buy", context: { cardTitle: "red" } }).backendNodeId, 2);
    assert.equal(resolveQuery(cards, { name: "Buy", nth: 0 }).backendNodeId, 1);
    const hidden = ir([element(1, "Go", { visible: false }), element(2, "Go")]);
    assert.equal(resolveQuery(hidden, { name: "Go" }).backendNodeId, 2);
  });

  it("explains a miss", () => {
    assert.throws(() => resolveQuery(cards, { name: "Sell" }), failure("element_not_found"));
    assert.throws(() => resolveQuery(ir([], { truncated: true }), { name: "x" }),
      failure("incomplete_context"));
    assert.throws(() => resolveQuery(cards, {}), failure("invalid_request"));
  });

  it("rates identity, not outcome", () => {
    const one = element(1, "Go");
    assert.equal(identityConfidence(one, ir([one]), "query").level, "high");
    assert.equal(identityConfidence(one, ir([one]), "re_resolved").level, "medium");
    assert.equal(identityConfidence(one, ir([one], { truncated: true }), "query").level, "low");
    assert.equal(identityConfidence(one, ir([one], { truncated: true }), "reference").level, "high");
  });
});

describe("policy", () => {
  const plain = { type: "button", autocomplete: "", inForm: false, submits: false };

  it("classifies consequential actions", () => {
    assert.equal(isConsequential("click", ["Pay now"], plain), true);
    assert.equal(isConsequential("click", ["भुगतान करें"], plain), true);
    assert.equal(isConsequential("click", ["Next"], { ...plain, submits: true }), true);
    assert.equal(isConsequential("press", [""], { ...plain, inForm: true }, "Enter"), true);
    assert.equal(isConsequential("press", [], null, "Enter"), true);
    assert.equal(isConsequential("click", ["Show details"], plain), false);
    assert.equal(isConsequential("fill", ["Order note"], plain), false);
  });

  it("protects secret fields", () => {
    assert.equal(isSensitiveField({ ...plain, type: "password" }, ""), true);
    assert.equal(isSensitiveField({ ...plain, autocomplete: "cc-number" }, ""), true);
    assert.equal(isSensitiveField(plain, "Enter OTP"), true);
    assert.equal(isSensitiveField(plain, "City"), false);
  });

  it("blocks local, private and non-http navigation", () => {
    for (const url of ["http://127.0.0.1/", "http://2130706433/", "http://localhost./",
      "http://169.254.169.254/", "http://10.0.0.1/", "http://[::1]/", "file:///etc/passwd",
      "javascript:alert(1)", "https://u:p@example.com/"]) {
      assert.equal(navigationProblem(url), "navigation_blocked", url);
    }
    assert.equal(navigationProblem("https://example.com/"), null);
    assert.equal(navigationProblem("about:blank"), null);
  });
});

describe("recovery and observation", () => {
  it("never retries a dispatched click or a consequential action", () => {
    assert.equal(mayRetry("occluded", "click", false, false), true);
    assert.equal(mayRetry("timeout", "click", true, false), false);
    assert.equal(mayRetry("verification_failed", "fill", true, false), true);
    assert.equal(mayRetry("verification_failed", "select", true, true), false);
    assert.equal(mayRetry("ambiguous_target", "click", false, false), false);
  });

  it("classifies browser errors", () => {
    assert.equal(classify(new NeiaError("CDP_TIMEOUT", "x")).code, "timeout");
    assert.equal(classify(new Error("secret")).message, "Unexpected browser error");
  });

  it("summarises only document and XHR traffic and redacts tokens", () => {
    const base = { sessionId: "s", url: "" };
    const summary = summarizeNetwork([
      { ...base, seq: 1, kind: "request", requestId: "1", resourceType: "XHR" },
      { ...base, seq: 2, kind: "response", requestId: "1", resourceType: "XHR", status: 500 },
      { ...base, seq: 3, kind: "request", requestId: "2", resourceType: "Image" },
    ]);
    assert.deepEqual(summary, { requests: 1, documentStatus: null, failed: 0, errorResponses: 1 });
    assert.equal(redactPath("https://a.test/reset/abc123abc123abc123abc123abc/x?t=1"),
      "https://a.test/reset/[redacted]/x");
  });
});
