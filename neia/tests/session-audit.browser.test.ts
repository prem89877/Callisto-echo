/** Task 5: session and CDP attach audit on a real Chromium. Skipped when none is configured. */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";
import type { SecurityAuditEvent } from "../src/security.ts";

const chrome = process.env.NEIA_CHROME_PATH ?? "";

describe("session audit (browser)", { skip: !existsSync(chrome), timeout: 60_000 }, () => {
  it("records start, CDP attach, tab attach and stop", async () => {
    const root = mkdtempSync(join(tmpdir(), "neia-audit-"));
    const events: SecurityAuditEvent[] = [];
    const session = new BrowserSession({
      userId: "u1", profileId: "p1", profiles: new ProfileManager(root), headless: true,
      unsafeNoSandbox: process.env.NEIA_NO_SANDBOX === "1",
      actions: { audit: { write: async (e) => void events.push(e) } },
    });
    try {
      await session.start();
      await session.newTab();
      await session.stop();
    } finally {
      await session.stop();
      rmSync(root, { recursive: true, force: true });
    }
    const codes = events.map((e) => e.reasonCode);
    for (const code of ["PROFILE_OPENED", "CDP_ATTACHED", "CDP_TARGET_ATTACHED", "SESSION_STARTED", "SESSION_STOPPED"]) {
      assert.ok(codes.includes(code), `${code} missing: ${codes}`);
    }
    assert.ok(!codes.includes("BROWSER_CRASHED"));
  });
});
