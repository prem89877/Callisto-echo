import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cdpTimeoutMs } from "../src/infra/launcher.ts";

describe("cdpTimeoutMs", () => {
  it("defaults to 15s when unset or invalid", () => {
    for (const raw of [undefined, "", "abc", "0", "500", "999999"]) {
      assert.equal(cdpTimeoutMs(raw), 15_000);
    }
  });
  it("accepts a value between 1s and 300s", () => {
    assert.equal(cdpTimeoutMs("60000"), 60_000);
    assert.equal(cdpTimeoutMs("1000"), 1_000);
  });
});
