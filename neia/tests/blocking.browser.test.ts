/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
/** Real Chromium over a raw CDP socket. Skipped when CHROME_PATH is not set. */
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { detectChallenges, inspectPage } from "../src/infra/challenge.ts";
import { DownloadGuard } from "../src/infra/downloads.ts";

const chrome = process.env.CHROME_PATH ?? "";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("blocking (browser)", { skip: !existsSync(chrome), timeout: 60_000 }, () => {
  let proc: ChildProcess, server: Server, ws: WebSocket, dir: string, base: string, page: string, seq = 0;
  const pending = new Map<number, (m: any) => void>();
  const listeners = new Map<string, Set<(p: any) => void>>();
  const cdp = {
    send(method: string, params: object = {}, sessionId?: string): Promise<any> {
      const id = ++seq;
      return new Promise((ok, no) => {
        pending.set(id, (m) => (m.error ? no(new Error(m.error.message)) : ok(m.result)));
        ws.send(JSON.stringify({ id, method, params, sessionId }));
      });
    },
    on(method: string, l: (p: any) => void) {
      const set = listeners.get(method) ?? new Set();
      listeners.set(method, set.add(l));
      return () => void set.delete(l);
    },
  };
  const goto = async (path: string) => {
    await cdp.send("Page.navigate", { url: base + path }, page);
    await sleep(500);
  };

  before(async () => {
    server = createServer((req, res) => {
      if (req.url === "/file") {
        res.writeHead(200, { "content-disposition": "attachment; filename=x.txt" }).end("data");
        return;
      }
      const csp = req.url === "/csp" ? { "content-security-policy": "default-src 'none'" } : {};
      res.writeHead(200, { "content-type": "text/html", ...csp }).end(req.url === "/challenge"
        ? `<title>Just a moment...</title><div class="g-recaptcha" style="width:200px;height:50px">x</div>
           <input autocomplete="one-time-code">`
        : `<title>ok</title><a id="d" href="/file">get</a><input type="password" hidden>`);
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    dir = mkdtempSync(join(tmpdir(), "neia-"));
    proc = spawn(chrome, ["--headless=new", "--no-sandbox", "--remote-debugging-port=0",
      `--user-data-dir=${dir}`, "about:blank"], { env: { ...process.env, HOME: dir } });
    const url = await new Promise<string>((ok, no) => {
      proc.stderr!.on("data", (d) => { const m = /ws:\/\/\S+/.exec(String(d)); if (m) ok(m[0]); });
      proc.on("exit", () => no(new Error("chrome exited")));
    });
    ws = new WebSocket(url);
    ws.onmessage = (e) => {
      const m = JSON.parse(String(e.data));
      if (m.id) { pending.get(m.id)?.(m); pending.delete(m.id); }
      else listeners.get(m.method)?.forEach((l) => l(m.params));
    };
    await new Promise((r) => { ws.onopen = r; });
    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
    page = (await cdp.send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
    await cdp.send("Page.enable", {}, page);
  });

  after(async () => {
    ws?.close();
    proc?.kill("SIGKILL");
    server?.close();
    await sleep(300);
    rmSync(dir, { recursive: true, force: true });
  });

  test("real probe detects the challenge page", async () => {
    await goto("/challenge");
    const out = await inspectPage(cdp, page);
    assert.equal(out.status, "ok");
    if (out.status === "ok") assert.deepEqual(detectChallenges(out.signals), ["captcha", "anti_bot", "otp"]);
  });

  test("hidden password field and strict CSP page are not challenges", async () => {
    for (const path of ["/", "/csp"]) {
      await goto(path);
      const out = await inspectPage(cdp, page);
      assert.equal(out.status, "ok");
      if (out.status === "ok") assert.deepEqual(detectChallenges(out.signals), []);
    }
  });

  test("a download is blocked and no file reaches disk", async () => {
    const guard = new DownloadGuard(cdp);
    await guard.enable();
    await goto("/");
    await cdp.send("Runtime.evaluate", { expression: "document.getElementById('d').click()" }, page);
    await sleep(1000);
    assert.equal(guard.blocked.length, 1);
    const files = readdirSync(dir, { recursive: true }).map(String);
    assert.equal(files.filter((f) => /(^|\/)x\.txt|\.crdownload$/.test(f)).length, 0);
  });
});
