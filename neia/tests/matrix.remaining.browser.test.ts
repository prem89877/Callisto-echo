/** Prompt 4 Task 2: remaining matrix rows (H1-H7), executed on real Chromium via the local fixture server. */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { runHarness } from "./harness/run.ts";

const chrome = process.env.NEIA_CHROME_PATH ?? "";
const IDS = ["H1", "H2", "H3", "H4", "H5", "H6", "H7"];

describe("remaining evidence matrix rows (real browser)",
  { skip: !existsSync(chrome), timeout: 240_000 }, () => {
    it("executes and validates every remaining row", async () => {
      const outDir = mkdtempSync(join(tmpdir(), "neia-matrix-rest-"));
      try {
        const { evidence } = await runHarness({
          chrome, outDir, only: IDS, noSandbox: process.env.NEIA_NO_SANDBOX === "1",
        });
        const rows = evidence.tests.filter((row) => IDS.includes(row.id));
        // Printed so a CI failure names the row and the reason without opening the evidence file.
        for (const row of rows) console.log(`${row.status.padEnd(7)} ${row.id} ${row.scenario} ${row.reason}`);
        assert.deepEqual(rows.map((row) => row.id), IDS);
        assert.deepEqual(rows.filter((row) => row.status !== "PASS" || row.executed !== true)
          .map((row) => `${row.id}:${row.status}:${row.reason}`), []);
      } finally {
        rmSync(outDir, { recursive: true, force: true });
      }
    });
  });
