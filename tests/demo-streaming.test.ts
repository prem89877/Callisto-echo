import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { pickMockScript } from "../config/demo-streaming.ts";

describe("pickMockScript", () => {
  it("fails the first attempt for an error prompt, so Retry has something to recover from", () => {
    const first = pickMockScript("please error", 0);
    assert.equal(first.kind, "error");
  });

  it("succeeds when an error prompt is retried", () => {
    const retry = pickMockScript("please error", 1);
    assert.equal(retry.kind, "text");
  });

  it("picks code and long samples by keyword, and a default otherwise", () => {
    const code = pickMockScript("show code", 0);
    const long = pickMockScript("something long", 0);
    const plain = pickMockScript("hello", 0);
    assert.ok(code.kind === "text" && code.text.includes("```ts"));
    assert.ok(long.kind === "text" && long.text.length > 2000);
    assert.ok(plain.kind === "text" && plain.text.length > 0);
  });

  it("never returns empty text", () => {
    for (const prompt of ["", "hello", "code", "long", "error"]) {
      const script = pickMockScript(prompt, 1);
      assert.ok(script.kind === "text" && script.text.trim().length > 0, prompt);
    }
  });
});
