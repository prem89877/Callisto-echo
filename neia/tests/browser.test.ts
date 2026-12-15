/**
 * Integration tests against a real Chromium. Skipped unless NEIA_CHROME_PATH (or an
 * installed Chrome) exists. Set NEIA_NO_SANDBOX=1 only in root containers.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { findChrome } from "../src/infra/launcher.ts";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";

let available = true;
try {
  findChrome();
} catch {
  available = false;
}

const MAIN = (other: string) => `<!doctype html><title>fixture</title>
<script>
  window.hookGlobals = Object.getOwnPropertyNames(window).filter((k) => /neia/i.test(k));
</script>
<div id="open"></div><div id="closed"></div>
<div id="declarative"><template shadowrootmode="closed"><button>Declared</button></template></div>
<input type="password" value="hunter2" aria-label="Password">
<p id="result"></p>
<script>
  document.getElementById("open").attachShadow({mode:"open"}).innerHTML = "<a href='#'>OpenLink</a>";
  const root = document.getElementById("closed").attachShadow({mode:"closed"});
  root.innerHTML = "<button>ClosedButton</button><div></div>";
  root.lastChild.attachShadow({mode:"closed"}).innerHTML = "<button>Nested</button>";
  let error = "none";
  try { document.createElement("input").attachShadow({mode:"open"}); } catch (e) { error = e.name; }
  result.textContent = [error, Element.prototype.attachShadow.name,
    Element.prototype.attachShadow.length, hookGlobals.length].join("|");
</script>
<iframe src="/child"></iframe><iframe src="${other}/oopif"></iframe>`;

const PAGES: Record<string, string> = {
  "/child": `<div id="h"></div><script>h.attachShadow({mode:"closed"}).innerHTML="<button>SameOrigin</button>"</script>`,
  "/oopif": `<div id="h"></div><script>h.attachShadow({mode:"closed"}).innerHTML="<button>CrossSite</button>"</script>`,
  "/tamper": `<script>const o=Element.prototype.attachShadow;Element.prototype.attachShadow=function(i){return o.call(this,i)}</script><div id="h"></div><script>h.attachShadow({mode:"closed"}).innerHTML="<button>Still</button>"</script>`,
  "/cookie": "<p>cookie</p>",
};

describe("browser integration", { skip: !available, timeout: 90_000 }, () => {
  const root = mkdtempSync(join(tmpdir(), "neia-it-"));
  const server = createServer((req, res) => {
    const port = (server.address() as AddressInfo).port;
    const path = (req.url ?? "/").split("?")[0];
    res.setHeader("content-type", "text/html");
    if (path === "/cookie") res.setHeader("set-cookie", "sid=1; Max-Age=3600; HttpOnly");
    if (path === "/whoami") return res.end(`<p>${req.headers.cookie ?? "anonymous"}</p>`);
    res.end(path === "/" ? MAIN(`http://localhost:${port}`) : (PAGES[path] ?? ""));
  });
  let base = "";
  const session = new BrowserSession({
    userId: "tester",
    profileId: "it",
    profiles: new ProfileManager(root),
    headless: true,
    unsafeNoSandbox: process.env.NEIA_NO_SANDBOX === "1",
    extraArgs: ["--site-per-process"],
  });
  let tab = "";

  before(async () => {
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    await session.start();
    tab = await session.newTab(`${base}/?secret=abc`);
  });
  after(async () => {
    await session.stop();
    server.close();
    rmSync(root, { recursive: true, force: true });
  });

  it("captures open, closed, nested and framed shadow roots", async () => {
    const { snapshot, wire } = await session.inspect(tab);
    const names = snapshot.elements.map((e) => e.name);
    for (const name of ["OpenLink", "ClosedButton", "Nested", "Declared", "SameOrigin", "CrossSite"]) {
      assert.ok(names.includes(name), `${name} missing from ${names.join()}`);
    }
    const captured = snapshot.shadowRoots.filter((r) => r.states.includes("js_reference_captured"));
    assert.equal(captured.length, 5);
    assert.ok(captured.every((r) => !r.referenceMismatch && r.states.includes("cdp_serialized")));
    const missed = snapshot.shadowRoots.filter((r) => r.hookMiss);
    assert.deepEqual(missed.map((r) => r.hookMiss), ["declarative_or_prehook"]);
    assert.ok(snapshot.frames.every((f) => f.hook.status === "installed"), JSON.stringify(snapshot.frames));
    assert.ok(session.targets.family(tab).length === 2, "expected one out-of-process frame");
    assert.ok(!wire.compact_ir.includes("hunter2") && !wire.raw_content.includes("hunter2"));
    assert.ok(!wire.compact_ir.includes("secret=abc"));
  });

  it("preserves native semantics and adds no page global", async () => {
    const { wire } = await session.inspect(tab);
    assert.ok(wire.raw_content.includes("NotSupportedError|attachShadow|1|0"), wire.raw_content);
  });

  it("reports a replaced hook and still inspects through CDP", async () => {
    await session.navigate(tab, `${base}/tamper`);
    const { snapshot } = await session.inspect(tab);
    assert.equal(snapshot.frames[0].hook.status, "tampered");
    assert.equal(snapshot.shadowRoots[0].hookMiss, "hook_tampered");
    assert.ok(snapshot.elements.some((e) => e.name === "Still" && e.inClosedShadow));
  });

  it("persists cookies across restart and clears them per site", async () => {
    await session.navigate(tab, `${base}/cookie`);
    await session.stop();
    await session.start();
    tab = await session.newTab(`${base}/whoami`);
    assert.ok((await session.inspect(tab)).wire.raw_content.includes("sid=1"));
    await session.clearSite(tab, base);
    await session.navigate(tab, `${base}/whoami?again`);
    assert.ok((await session.inspect(tab)).wire.raw_content.includes("anonymous"));
  });

  it("does not drop the live lock when a second session fails to start", async () => {
    const second = new BrowserSession({
      userId: "tester", profileId: "it", profiles: new ProfileManager(root), headless: true,
    });
    await assert.rejects(second.start(), { code: "PROFILE_LOCKED" });
    await assert.rejects(second.start(), { code: "PROFILE_LOCKED" });
  });

  it("observes network metadata and rejects unsafe navigation", async () => {
    assert.ok(session.targets.network.some((n) => n.status === 200));
    await assert.rejects(session.navigate(tab, "file:///etc/passwd"), { code: "NAVIGATION_FAILED" });
  });
});
