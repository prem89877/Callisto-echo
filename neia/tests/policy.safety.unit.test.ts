import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isConsequential, isSensitiveField, navigationProblem, type FieldFacts } from "../src/actions/policy.ts";

const field = (over: Partial<FieldFacts> = {}): FieldFacts =>
  ({ type: "text", autocomplete: "", inForm: false, submits: false, ...over });

describe("sensitive fields: the agent must never type secrets", () => {
  it("flags password inputs and secret autocomplete tokens", () => {
    assert.equal(isSensitiveField(field({ type: "password" }), ""), true);
    for (const ac of ["cc-number", "cc-csc", "cc-exp", "one-time-code", "current-password", "new-password", "off cc-number"]) {
      assert.equal(isSensitiveField(field({ autocomplete: ac }), ""), true, ac);
    }
  });
  it("flags OTP, CVV, PIN, password and card-number fields by accessible name", () => {
    for (const name of ["Password", "Enter OTP", "One-time code", "one time password", "CVV", "CVC", "Card number", "PIN"]) {
      assert.equal(isSensitiveField(field(), name), true, name);
    }
  });
  it("does not flag ordinary fields", () => {
    for (const name of ["Search", "Email", "Full name", "Pincode area", "Coupon"]) {
      assert.equal(isSensitiveField(field(), name), false, name);
    }
  });
});

describe("risky buttons (English and Hindi) are consequential", () => {
  it("treats Hindi payment, purchase, order, delete, send, confirm and cancel labels as risky clicks", () => {
    for (const name of ["भुगतान करें", "खरीदें", "ऑर्डर करें", "हटाएं", "भेजें", "पुष्टि करें", "रद्द करें"]) {
      assert.equal(isConsequential("click", [name], field()), true, name);
    }
  });
  it("treats English payment and submission labels as risky clicks", () => {
    for (const name of ["Pay now", "Buy", "Place order", "Delete account", "Submit", "Confirm booking"]) {
      assert.equal(isConsequential("click", [name], field()), true, name);
    }
  });
  it("treats submit buttons and Enter in a form as consequential whatever the label", () => {
    assert.equal(isConsequential("click", ["Go"], field({ submits: true })), true);
    assert.equal(isConsequential("press", [], field({ inForm: true }), "Enter"), true);
  });
  it("fails closed when the element could not be probed", () => {
    assert.equal(isConsequential("click", ["anything"], null), true);
  });
  it("leaves harmless clicks alone", () => {
    assert.equal(isConsequential("click", ["Show details"], field()), false);
    assert.equal(isConsequential("click", ["विवरण देखें"], field()), false);
  });
});

describe("private hosts are blocked unless explicitly allowed", () => {
  it("blocks loopback, RFC1918, link-local, CGNAT, IPv6-local and .local/.internal names by default", () => {
    for (const url of [
      "http://localhost/", "http://127.0.0.1/", "http://10.0.0.5/", "http://172.16.0.1/", "http://192.168.1.1/",
      "http://169.254.169.254/latest/meta-data", "http://100.64.0.1/", "http://[::1]/", "http://printer.local/",
      "http://svc.internal/",
    ]) {
      assert.equal(navigationProblem(url), "navigation_blocked", url);
      assert.equal(navigationProblem(url, false), "navigation_blocked", url);
    }
  });
  it("blocks non-http schemes and embedded credentials", () => {
    assert.equal(navigationProblem("file:///etc/passwd"), "navigation_blocked");
    assert.equal(navigationProblem("https://user:pw@example.com/"), "navigation_blocked");
  });
  it("allows private hosts only when the flag is passed", () => {
    assert.equal(navigationProblem("http://127.0.0.1:8080/", true), null);
    assert.equal(navigationProblem("https://example.com/"), null);
  });
});
