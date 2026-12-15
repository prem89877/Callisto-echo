/** Prompt 3 integration tests against a real Chromium; skipped when none is installed. */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, describe, it } from "node:test";
import type { ActionRequest, ActionResult } from "../src/actions/types.ts";
import { findChrome } from "../src/infra/launcher.ts";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";

let available = true;
try {
  findChrome();
} catch {
  available = false;
}

const MAIN = (other: string) => `<!doctype html><title>actions</title>
<label><input type="checkbox" id="news"> Newsletter</label>
<label for="city">City</label><input id="city" value="old">
<input type="password" aria-label="Password">
<label for="size">Size</label><select id="size"><option value="s">Small</option><option value="l">Large</option></select>
<button id="show">Show details</button><div id="out"></div>
<div class="product-card"><h3>Blue</h3><span id="price">₹499</span><button id="buy">Buy</button></div>
<div class="product-card"><h3>Red</h3><span>₹799</span><button>Buy</button></div>
<button disabled>Disabled</button>
<div style="position:relative;width:200px"><button>Covered</button>
<div style="position:absolute;inset:0;background:#000"></div></div>
<button id="ask">Ask me</button>
<button id="noop">Nothing</button>
<div id="host"></div>
<iframe src="${other}/oopif" style="width:300px;height:80px"></iframe>
<script>
window.log = [];
document.getElementById("show").onclick = () => document.getElementById("out").textContent = "Details shown";
document.getElementById("buy").onclick = () => { window.log.push("buy");
  document.getElementById("out").textContent = "Order placed"; };
document.getElementById("ask").onclick = () => { window.answer = confirm("Proceed?"); };
const root = document.getElementById("host").attachShadow({ mode: "closed" });
root.innerHTML = '<input aria-label="Shadow note">';
</script>`;

describe("action engine (browser)", { skip: !available, timeout: 120_000 }, () => {
  const root = mkdtempSync(join(tmpdir(), "neia-act-"));
  let other = "";
  let origin = "";
  const server = createServer((req, res) => {
    res.setHeader("content-type", "text/html; charset=utf-8");
    const path = (req.url ?? "/").split("?")[0];
    if (path === "/missing") res.statusCode = 404;
    res.end(path === "/" ? MAIN(other)
      : path === "/oopif" ? `<button onclick="this.textContent='Opened'">Open panel</button>` : "");
  });
  let decision: "approved" | "denied" = "approved";
  let onApproval = async () => {};
  const approvals: string[] = [];
  const session = new BrowserSession({
    userId: "tester",
    profileId: "act",
    profiles: new ProfileManager(root),
    headless: true,
    unsafeNoSandbox: process.env.NEIA_NO_SANDBOX === "1",
    extraArgs: ["--site-per-process"],
    actions: {
      allowPrivateHosts: true,
      // Test-only: the real CIMS/AASF gates are covered by security.test.ts with fakes.
      requireCapabilities: false,
      allowLegacyApprovals: true,
      approvals: {
        request: async (summary) => {
          approvals.push(summary);
          await onApproval();
          return decision;
        },
      },
    },
  });
  let tab = "";
  let count = 0;
  type Draft = ActionRequest extends infer R ? R extends ActionRequest ? Omit<R, "id" | "targetId"> : never : never;
  const act = (request: Draft, id = `r${++count}`): Promise<ActionResult> =>
    session.actions.execute({ ...request, id, targetId: tab } as ActionRequest);
  const evaluate = async (expression: string) => {
    const { sessionId } = session.targets.page(tab);
    const cdp = (session as unknown as { browser: { connection: { send: (...a: unknown[]) => Promise<{ result: { value: unknown } }> } } })
      .browser.connection;
    return (await cdp.send("Runtime.evaluate", { expression, returnByValue: true }, sessionId)).result.value;
  };
  const why = (r: ActionResult) => JSON.stringify(r);

  before(async () => {
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const { port } = server.address() as AddressInfo;
    origin = `http://127.0.0.1:${port}`;
    other = `http://localhost:${port}`;
    await session.start();
    tab = await session.newTab(`${origin}/`);
  });
  beforeEach(() => {
    decision = "approved";
    onApproval = async () => {};
    approvals.length = 0;
  });
  after(async () => {
    await session.stop();
    server.close();
    rmSync(root, { recursive: true, force: true });
  });

  it("verifies click, fill and select by their own criteria", async () => {
    const box = await act({ kind: "click", target: { query: { name: "Newsletter" } } });
    assert.equal(box.state, "verified", why(box));
    const fill = await act({ kind: "fill", target: { query: { name: "City" } }, text: "Pune" });
    assert.equal(fill.state, "verified", why(fill));
    assert.equal(await evaluate(`document.getElementById("city").value`), "Pune");
    const select = await act({ kind: "select", target: { query: { name: "Size" } }, values: ["Large"] });
    assert.equal(select.state, "verified", why(select));
  });

  it("separates dispatch from verified outcome", async () => {
    const shown = await act({ kind: "click", target: { query: { name: "Show details" } },
      expect: { type: "text", includes: "Details shown" } });
    assert.equal(shown.state, "verified", why(shown));
    const nothing = await act({ kind: "click", target: { query: { name: "Nothing" } } });
    assert.equal(nothing.state, "uncertain", why(nothing));
    const unmet = await act({ kind: "click", target: { query: { name: "Nothing" } },
      expect: { type: "text", includes: "never" }, timeoutMs: 200 });
    assert.equal(unmet.state, "failed", why(unmet));
    assert.equal(unmet.retrySafe, false);
  });

  it("types into a closed shadow root and clicks inside an OOPIF", async () => {
    const note = await act({ kind: "fill", target: { query: { name: "Shadow note" } }, text: "hi" });
    assert.equal(note.state, "verified", why(note));
    const panel = await act({ kind: "click", target: { query: { name: "Open panel" } },
      expect: { type: "element", query: { name: "Opened" } } });
    assert.equal(panel.state, "verified", why(panel));
  });

  it("stops on ambiguity, secrets, disabled and covered elements", async () => {
    const two = await act({ kind: "click", target: { query: { name: "Buy" } } });
    assert.equal(two.failure?.code, "ambiguous_target", why(two));
    assert.equal(two.candidates.length, 2);
    const secret = await act({ kind: "fill", target: { query: { name: "Password" } }, text: "x" });
    assert.equal(secret.failure?.code, "sensitive_field");
    const off = await act({ kind: "click", target: { query: { name: "Disabled" } } });
    assert.equal(off.failure?.code, "not_interactable");
    const covered = await act({ kind: "click", target: { query: { name: "Covered" } } });
    assert.equal(covered.failure?.code, "occluded", why(covered));
    assert.equal(covered.attempts, 2);
    assert.equal(covered.dispatched, false);
  });

  const buy: Draft = { kind: "click", target: { query: { name: "Buy", context: { cardTitle: "Blue" } } },
    expect: { type: "text", includes: "Order placed" } };

  it("dispatches a consequential click only when approved, and only once", async () => {
    decision = "denied";
    const denied = await act(buy);
    assert.equal(denied.failure?.code, "approval_denied", why(denied));
    assert.equal(await evaluate("window.log.length"), 0);

    decision = "approved";
    onApproval = async () => void await evaluate(`document.getElementById("price").textContent = "₹999"`);
    const changed = await act(buy);
    assert.equal(changed.failure?.code, "layout_changed", why(changed));
    assert.equal(await evaluate("window.log.length"), 0);

    onApproval = async () => {};
    const placed = await act(buy, "order-1");
    assert.equal(placed.state, "verified", why(placed));
    assert.match(approvals.at(-1)!, /999/);
    const again = await act(buy, "order-1");
    assert.equal(again.failure?.code, "duplicate_request");
    assert.equal(await evaluate("window.log.length"), 1);
  });

  it("reports a dialog, blocks other actions and gates accepting it", async () => {
    const opened = await act({ kind: "click", target: { query: { name: "Ask me" } } });
    assert.equal(opened.failure?.code, "unexpected_dialog", why(opened));
    assert.equal(opened.state, "uncertain");
    const blocked = await act({ kind: "click", target: { query: { name: "Show details" } } });
    assert.equal(blocked.failure?.code, "unexpected_dialog");
    decision = "denied";
    assert.equal((await act({ kind: "dialog", accept: true })).failure?.code, "approval_denied");
    const dismissed = await act({ kind: "dialog", accept: false });
    assert.equal(dismissed.state, "verified", why(dismissed));
    assert.equal(await evaluate("window.answer"), false);
  });

  it("re-resolves a re-rendered element but refuses a renamed one", async () => {
    const ids = async (name: string) =>
      (await session.context.capture(tab)).ir.elements.find((e) => e.name === name)!.id;
    const show = await ids("Show details");
    await evaluate(`(() => { const b = document.getElementById("show"), c = b.cloneNode(true);
      c.onclick = b.onclick; b.replaceWith(c); })()`);
    const again = await act({ kind: "click", target: { elementId: show } });
    assert.equal(again.identity?.level, "medium", why(again));
    assert.equal(again.dispatched, true);
    const noop = await ids("Nothing");
    await evaluate(`document.getElementById("noop").textContent = "Delete all"`);
    const renamed = await act({ kind: "click", target: { elementId: noop } });
    assert.equal(renamed.failure?.code, "layout_changed", why(renamed));
    assert.equal(renamed.dispatched, false);
  });

  it("navigates with status verification and manages tabs", async () => {
    const missing = await act({ kind: "navigate", url: `${origin}/missing` });
    assert.equal(missing.failure?.code, "navigation_failed", why(missing));
    const ok = await act({ kind: "navigate", url: `${origin}/` });
    assert.equal(ok.state, "verified", why(ok));
    const bad = await act({ kind: "navigate", url: "file:///etc/passwd" });
    assert.equal(bad.failure?.code, "navigation_blocked");
    const opened = await act({ kind: "new_tab", url: `${origin}/` });
    assert.ok(opened.newTargetId, why(opened));
    const main = tab;
    tab = opened.newTargetId;
    const closed = await act({ kind: "close_tab" });
    tab = main;
    assert.equal(closed.state, "verified", why(closed));
  });
});
