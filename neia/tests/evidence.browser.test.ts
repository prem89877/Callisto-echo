/** Task 6: the full A-G matrix on a real Chromium. Skipped when none is configured. */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { runHarness } from "./harness/run.ts";

const chrome = process.env.NEIA_CHROME_PATH ?? "";

describe("evidence harness (browser)", { skip: !existsSync(chrome), timeout: 200_000 }, () => {
  it("passes every matrix row and records it as executed", async () => {
    const outDir = mkdtempSync(join(tmpdir(), "neia-evidence-"));
    try {
      const { evidence } = await runHarness({ chrome, outDir, noSandbox: process.env.NEIA_NO_SANDBOX === "1" });
      const bad = evidence.tests.filter((t) => t.status !== "PASS" || !t.executed);
      assert.deepEqual(bad.map((t) => `${t.id} ${t.status} ${t.reason}`), []);
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });
});
