/** Task 6: validator rules, TS/Python parity, and the harness never passing without a browser. */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { runHarness, SCENARIOS } from "./harness/run.ts";
import { validateEvidence } from "./harness/validate.ts";

const cases: { name: string; valid: boolean; record: object }[] = JSON.parse(
  readFileSync(new URL("./fixtures/evidence-parity.json", import.meta.url), "utf8"));
const wrap = (record: object) => ({
  schemaVersion: "neia.test-evidence/1.0", runAt: "2026-01-01T00:00:00Z", gitSha: "unknown",
  browser: null, tests: [record],
});

describe("evidence validator", () => {
  for (const c of cases) {
    it(c.name, () => {
      const problems = validateEvidence(wrap(c.record));
      assert.equal(problems.length === 0, c.valid, problems.join("; "));
    });
  }
  it("rejects a missing top-level field", () => assert.ok(validateEvidence({ tests: [] }).length));
});

describe("harness without a usable browser", () => {
  const run = async (chrome: string) => {
    const outDir = mkdtempSync(join(tmpdir(), "neia-evidence-"));
    try {
      const { file, evidence } = await runHarness({ chrome, outDir });
      assert.deepEqual(validateEvidence(JSON.parse(readFileSync(file, "utf8"))), []);
      return evidence.tests;
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  };

  it("marks every row SKIPPED when there is no Chromium", async () => {
    const rows = await run("");
    assert.equal(rows.length, SCENARIOS.length);
    assert.deepEqual(new Set(rows.map((r) => r.matrix)), new Set("ABCDEFGH"));
    assert.ok(rows.every((r) => r.status === "SKIPPED" && !r.executed && r.capabilityLevel !== "verified"));
  });

  it("marks every row BLOCKED when the browser cannot start", async () => {
    const rows = await run(process.execPath);
    assert.ok(rows.every((r) => r.status === "BLOCKED" && !r.executed), JSON.stringify(rows[0]));
  });
});
