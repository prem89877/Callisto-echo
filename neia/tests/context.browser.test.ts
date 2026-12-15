/** Prompt 2 integration tests against a real Chromium; skipped when none is installed. */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { applyDelta } from "../src/context/diff.ts";
import type { ContextIR } from "../src/context/ir.ts";
import { findChrome } from "../src/infra/launcher.ts";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";

let available = true;
try {
  findChrome();
} catch {
  available = false;
}

const MAIN = (other: string) => `<!doctype html><title>shop</title>
<style>body{margin:0;height:2000px} iframe{width:300px;height:120px;border:4px solid}</style>
<h2>Deals</h2>
<div class="product-card"><h3>Blue Shirt</h3><span>₹499</span><button>Buy</button></div>
<div class="product-card"><h3>Red Shirt</h3><span>₹799</span><button>Buy</button></div>
<form aria-label="Login"><label for="u">Username</label><input id="u">
<input type="password" id="p" aria-label="Password" value="hunter2"></form>
<button aria-label="Close">Delete account</button>
<button id="change">Before</button>
<div style="height:600px"></div>
<div style="position:relative;width:200px"><button id="covered">Covered</button>
<div style="position:absolute;inset:0;background:#000"></div></div>
<iframe id="oop" src="${other}/oopif"></iframe>
<script>document.getElementById("change").addEventListener("click", (e) => e.target.textContent = "After");</script>`;

const PAGES: Record<string, string> = {
  "/oopif": `<style>body{margin:0}</style><button style="margin:10px">Pay</button>`,
  "/next": `<button>Pay again</button>`,
};

describe("context engine (browser)", { skip: !available, timeout: 90_000 }, () => {
  const root = mkdtempSync(join(tmpdir(), "neia-ctx-"));
  let other = "";
  const server = createServer((req, res) => {
    res.setHeader("content-type", "text/html; charset=utf-8");
    const path = (req.url ?? "/").split("?")[0];
    res.end(path === "/" ? MAIN(other) : (PAGES[path] ?? ""));
  });
  const session = new BrowserSession({
    userId: "tester",
    profileId: "ctx",
    profiles: new ProfileManager(root),
    headless: true,
    unsafeNoSandbox: process.env.NEIA_NO_SANDBOX === "1",
    extraArgs: ["--site-per-process"],
  });
  let tab = "";
  let first: ContextIR;
  const byName = (ir: ContextIR, name: string) => {
    const found = ir.elements.find((e) => e.name === name);
    assert.ok(found, `${name} missing from ${ir.elements.map((e) => e.name).join()}`);
    return found;
  };
  const evaluate = async (expression: string) => {
    const { sessionId } = session.targets.page(tab);
    const cdp = (session as unknown as { browser: { connection: { send: (...a: unknown[]) => Promise<unknown> } } })
      .browser.connection;
    await cdp.send("Runtime.evaluate", { expression, awaitPromise: true }, sessionId);
  };

  before(async () => {
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const { port } = server.address() as AddressInfo;
    other = `http://localhost:${port}`;
    await session.start();
    tab = await session.newTab(`http://127.0.0.1:${port}/`);
    first = (await session.context.capture(tab)).ir;
  });
  after(async () => {
    await session.stop();
    server.close();
    rmSync(root, { recursive: true, force: true });
  });

  it("tracks frame identity and verified pre-script injection", () => {
    assert.equal(first.reconciliation, "complete");
    assert.equal(first.frames.length, 2);
    const oopif = first.frames.find((f) => f.isOopif)!;
    const main = first.frames.find((f) => !f.isOopif)!;
    assert.equal(oopif.parentFrameId, main.frameId);
    assert.equal(oopif.injection, "pre_script_verified", JSON.stringify(first.frames));
    assert.equal(oopif.capability, "full");
    assert.ok(!("sessionId" in oopif));
  });

  it("adds relationships, accessibility warnings and no typed values", () => {
    const buys = first.elements.filter((e) => e.name === "Buy");
    assert.deepEqual(buys.map((b) => b.context.card),
      [{ title: "Blue Shirt", price: "₹499" }, { title: "Red Shirt", price: "₹799" }]);
    assert.equal(byName(first, "Username").context.form, "Login");
    assert.equal(byName(first, "Password").hasValue, true);
    assert.ok(first.warnings.some((w) => w.code === "label_text_mismatch"));
    assert.ok(!JSON.stringify(first).includes("hunter2"));
  });

  it("selects by task and reports ambiguity", async () => {
    const red = await session.context.capture(tab, { query: "buy red shirt" });
    assert.equal(red.ambiguous, false);
    assert.equal((JSON.parse(red.wire.compact_ir) as ContextIR).elements[0].context.card?.title, "Red Shirt");
    assert.ok(!red.wire.raw_content.includes("Username"));
    assert.equal((await session.context.capture(tab, { query: "buy" })).ambiguous, true);
  });

  it("composes OOPIF coordinates and hit-tests through the parent", async () => {
    const pay = byName(first, "Pay");
    assert.ok(pay.bounds && pay.bounds.x >= 14 && pay.bounds.y > 600, JSON.stringify(pay.bounds));
    const shot = await session.context.screenshot(tab, pay.id, { scroll: true });
    assert.equal(shot.status, "captured", JSON.stringify(shot));
    assert.ok(shot.status === "captured" && shot.evidence.hitTest === "target",
      JSON.stringify(shot.status === "captured" && { ...shot.evidence, pngBase64: "" }));
    const covered = await session.context.screenshot(tab, byName(first, "Covered").id, { scroll: true });
    assert.ok(covered.status === "captured" && covered.evidence.hitTest === "occluded");
    const secret = await session.context.screenshot(tab, byName(first, "Password").id);
    assert.equal(secret.status, "sensitive_element");
  });

  it("re-inspects one element and refuses unsafe retries", async () => {
    await evaluate("scrollTo(0,0)");
    const { ir } = await session.context.capture(tab);
    const button = byName(ir, "Before");
    assert.equal((await session.context.reconcile(tab, button.id)).status, "current");
    await evaluate(`document.getElementById("change").click()`);
    const changed = await session.context.reconcile(tab, button.id);
    assert.deepEqual(changed.changes.includes("name"), true);
    assert.equal(changed.safeToRetry, false);
    assert.equal(changed.needsClarification, true);
    await evaluate(`document.getElementById("change").remove()`);
    assert.equal((await session.context.reconcile(tab, button.id)).status, "missing");
  });

  it("sends deltas and invalidates references after frame navigation", async () => {
    const before = (await session.context.capture(tab)).ir;
    const pay = byName(before, "Pay");
    await evaluate(`new Promise((done) => { const f = document.getElementById("oop");
      f.onload = done; f.src = "${other}/next"; })`);
    const { ir, delta } = await session.context.capture(tab);
    assert.ok(delta && delta.removedElements.includes(pay.id));
    assert.ok(delta.upsertedElements.some((e) => e.name === "Pay again"));
    assert.ok(delta.upsertedElements.length < ir.elements.length, "unchanged elements not resent");
    assert.deepEqual(new Set(applyDelta(before, delta).elements.map((e) => e.id)),
      new Set(ir.elements.map((e) => e.id)));
    assert.equal((await session.context.reconcile(tab, byName(ir, "Pay again").id)).status, "current");
  });

  it("keeps a frame's identity when it swaps between processes", async () => {
    const main = first.frames.find((f) => !f.isOopif)!;
    const swap = async (src: string) => {
      await evaluate(`new Promise((done) => { const f = document.getElementById("oop");
        f.onload = done; f.src = ${src}; })`);
      return (await session.context.capture(tab)).ir;
    };
    const local = await swap(`location.origin + "/next"`);
    const child = local.frames.find((f) => f.frameId !== main.frameId)!;
    assert.equal(local.frames.length, 2, JSON.stringify(local.frames));
    assert.equal(child.isOopif, false);
    const remote = await swap(`"${other}/oopif"`);
    const back = remote.frames.find((f) => f.frameId === child.frameId)!;
    assert.equal(back.isOopif, true, JSON.stringify(remote.frames));
    assert.ok(back.generation > child.generation);
    byName(remote, "Pay");
  });
});
