/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
/** Prompt 4 wiring through a real BrowserSession; skipped when no Chromium is installed. */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import type { ActionRequest } from "../src/actions/types.ts";
import type { HandoffNotice } from "../src/infra/handoff.ts";
import { findChrome } from "../src/infra/launcher.ts";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";
import type { SecurityAuditEvent } from "../src/security.ts";

let available = true;
try { findChrome(); } catch { available = false; }

describe("Prompt 4 enforcement (browser)", { skip: !available, timeout: 120_000 }, () => {
  const root = mkdtempSync(join(tmpdir(), "neia-enf-"));
  const events: SecurityAuditEvent[] = [];
  const notices: HandoffNotice[] = [];
  let origin = "";
  let other = "";
  const show = (label: string) =>
    `<button id="b">${label}</button><p id="o"></p><script nonce="n">document.getElementById("b").onclick=()=>{document.getElementById("o").textContent="shown"}</script>`;
  const server = createServer((req, res) => {
    const path = (req.url ?? "/").split("?")[0];
    if (path === "/file") {
      res.setHeader("content-disposition", "attachment; filename=secret-report.txt");
      return void res.end("data");
    }
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("content-security-policy", "script-src 'nonce-n'");
    res.end(path === "/captcha" ? `<div class="h-captcha" style="width:200px;height:80px"></div>${show("Show details")}`
      : path === "/download" ? `<a href="/file">Get report</a>`
      : path === "/frame" ? `<iframe src="${other}/inner" style="width:300px;height:120px"></iframe>`
      : path === "/leave" ? `<a href="${other}/inner">Read more</a>`
      : show("Show details"));
  });
  const session = new BrowserSession({
    userId: "tester", profileId: "enf", profiles: new ProfileManager(root), headless: true,
    unsafeNoSandbox: process.env.NEIA_NO_SANDBOX === "1",
    extraArgs: ["--site-per-process"],
    onHandoff: (n) => notices.push(n),
    actions: {
      allowPrivateHosts: true,
      audit: { write: async (e) => void events.push(e) },
      // CIMS reviews `origin` only; `other` is unreviewed.
      capabilities: {
        resolve: async (asked, operation) => asked !== origin ? null : {
          providerRef: "p", origin: asked, automation: "allowed", route: "browser",
          allowedOperations: [operation], restrictedOperations: [], requiredAuthentication: [],
          humanSteps: [], limitations: [], reviewStatus: "reviewed",
        },
      },
    },
  });
  let tab = "";
  let n = 0;
  const run = (action: object) =>
    session.actions.execute({ id: `r${++n}`, targetId: tab, ...action } as ActionRequest);
  const click = (name: string, id?: string) =>
    run({ kind: "click", target: { query: { name } }, timeoutMs: 1_500, ...(id ? { id } : {}) });
  const open = async (path: string) => {
    await session.navigate(tab, `${origin}${path}`);
    await new Promise((r) => setTimeout(r, 400));
  };

  before(async () => {
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const { port } = server.address() as AddressInfo;
    origin = `http://127.0.0.1:${port}`;
    other = `http://localhost:${port}`;
    await session.start();
    tab = await session.newTab();
  });
  after(async () => {
    await session.stop();
    server.close();
    rmSync(root, { recursive: true, force: true });
  });

  it("works under a strict page CSP: probe and pre-script hook are not blocked", async () => {
    await open("/");
    const result = await run({
      kind: "click", target: { query: { name: "Show details" } },
      expect: { type: "text", includes: "shown" },
    });
    assert.equal(result.state, "verified", JSON.stringify(result.failure));
    const frames = session.targets.frames.list(new Set([session.targets.page(tab).sessionId]));
    assert.equal(frames[0].injection, "pre_script_verified");
  });

  it("blocks on CAPTCHA, gates during handoff, and resumes only after the user cleared it", async () => {
    await open("/captcha");
    const blocked = await click("Show details", "cap-1");
    assert.equal(blocked.failure?.code, "human_step_required", JSON.stringify(blocked.failure));
    assert.equal(blocked.dispatched, false);
    assert.ok(events.some((e) => e.reasonCode === "CHALLENGE_CAPTCHA"));

    await session.handoff.begin("captcha", "cap-1");
    assert.equal((await run({ kind: "navigate", url: `${origin}/` })).dispatched, false);
    await assert.rejects(session.handoff.complete()); // still on screen

    await session.handoff.begin("captcha", "cap-1");
    // Stands in for the user solving it in the browser window.
    const cdp = (session as any).browser.connection;
    await cdp.send("Runtime.evaluate", { expression: "document.querySelector('.h-captcha').remove()" },
      session.targets.page(tab).sessionId);
    await session.handoff.complete();
    assert.equal(notices.at(-1)?.type, "handoff.complete");
    const again = await click("Show details", "cap-1");
    assert.equal(again.dispatched, true, JSON.stringify(again.failure));
  });

  it("refuses a handoff for a request that was never blocked", async () => {
    await assert.rejects(session.handoff.begin("captcha", "nope"), /HANDOFF_UNKNOWN_REQUEST/);
  });

  it("denies a download and reports download_blocked without the file name", async () => {
    await open("/download");
    const result = await click("Get report");
    assert.equal(result.failure?.code, "download_blocked", JSON.stringify(result.failure));
    assert.ok(events.some((e) => e.reasonCode === "DOWNLOAD_BLOCKED"));
    assert.ok(!JSON.stringify(events).includes("secret-report"));
    const dir = join(root);
    assert.ok(existsSync(dir));
    assert.ok(!readdirSync(dir, { recursive: true }).some((f) => String(f).endsWith("secret-report.txt")));
  });

  it("does not click inside a cross-origin frame that CIMS has not reviewed", async () => {
    await open("/frame");
    const result = await click("Show details");
    assert.equal(result.failure?.code, "navigation_blocked", JSON.stringify(result.failure));
    assert.equal(result.dispatched, false);
  });

  it("leaves an unreviewed origin that a click navigated to", async () => {
    await open("/leave");
    const result = await click("Read more");
    assert.equal(result.failure?.code, "navigation_blocked", JSON.stringify(result));
    assert.equal(result.state, "uncertain");
    const info = await (session as any).browser.connection.send("Target.getTargetInfo", { targetId: tab });
    assert.equal(info.targetInfo.url, "about:blank");
  });
});
