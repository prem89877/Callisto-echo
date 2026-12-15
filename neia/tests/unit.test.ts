import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { CdpConnection, type CdpTransport } from "../src/cdp/connection.ts";
import { redactUrl } from "../src/errors.ts";
import { buildArgs } from "../src/infra/launcher.ts";
import { buildSnapshot, toWire } from "../src/perception/context.ts";
import { personalProfileDirs, ProfileManager } from "../src/infra/profile.ts";
import { emptyInspection, isInteractive } from "../src/perception/inspect.ts";
import { BOOTSTRAP_SOURCE } from "../src/shadow/bootstrap.ts";

const root = mkdtempSync(join(tmpdir(), "neia-unit-"));
after(() => rmSync(root, { recursive: true, force: true }));
const code = (value: string) => ({ code: value });

describe("profile manager", () => {
  const profiles = new ProfileManager(join(root, "profiles"));

  it("rejects traversal and personal profile paths", () => {
    assert.throws(() => profiles.path("..", "p"), code("PROFILE_UNSAFE"));
    const personal = new ProfileManager(personalProfileDirs()[0]);
    assert.throws(() => personal.acquire("u", "p"), code("PROFILE_UNSAFE"));
  });

  it("allows one instance, and wipes only when released", () => {
    const lease = profiles.acquire("u1", "p1");
    assert.throws(() => profiles.acquire("u1", "p1"), code("PROFILE_LOCKED"));
    assert.throws(() => profiles.wipe("u1", "p1"), code("PROFILE_LOCKED"));
    lease.release();
    profiles.wipe("u1", "p1");
    profiles.acquire("u1", "p1").release();
  });

  it("refuses unmarked or world-readable directories", { skip: process.platform === "win32" }, () => {
    const foreign = profiles.path("u2", "p1");
    mkdirSync(foreign, { recursive: true, mode: 0o700 });
    writeFileSync(join(foreign, "Cookies"), "x");
    assert.throws(() => profiles.acquire("u2", "p1"), code("PROFILE_UNSAFE"));
    assert.throws(() => profiles.wipe("u2", "p1"), code("PROFILE_UNSAFE"));
    chmodSync(foreign, 0o755);
    assert.throws(() => profiles.acquire("u2", "p1"), code("PROFILE_UNSAFE"));
  });
});

describe("launch flags", () => {
  it("uses a pipe and never a port", () => {
    const args = buildArgs("/tmp/x");
    assert.ok(args.includes("--remote-debugging-pipe"));
    assert.ok(!args.some((a) => a.startsWith("--remote-debugging-port")));
  });

  it("rejects dangerous extra flags", () => {
    for (const flag of ["--remote-debugging-port=9222", "--disable-web-security", "--no-sandbox"]) {
      assert.throws(() => buildArgs("/tmp/x", { extraArgs: [flag] }), code("LAUNCH_FAILED"));
    }
  });
});

describe("cdp connection", () => {
  const fake = () => {
    const sent: string[] = [];
    let message: (m: string) => void = () => {};
    const transport: CdpTransport = {
      send: (m) => void sent.push(m),
      onMessage: (h) => (message = h),
      onClose: () => {},
    };
    return { sent, transport, reply: (m: object) => message(JSON.stringify(m)) };
  };

  it("correlates replies, errors and events", async () => {
    const { transport, reply } = fake();
    const cdp = new CdpConnection(transport);
    const events: string[] = [];
    cdp.on("X.event", (_p, s) => events.push(s ?? ""));
    const ok = cdp.send("A.a");
    const bad = cdp.send("B.b");
    reply({ method: "X.event", params: {}, sessionId: "s1" });
    reply({ id: 2, error: { message: "nope" } });
    reply({ id: 1, result: { v: 1 } });
    assert.deepEqual(await ok, { v: 1 });
    await assert.rejects(bad, code("CDP_ERROR"));
    assert.deepEqual(events, ["s1"]);
  });

  it("times out and rejects pending calls on close", async () => {
    const cdp = new CdpConnection(fake().transport, 10);
    await assert.rejects(cdp.send("A.a"), code("CDP_TIMEOUT"));
    const pending = cdp.send("B.b");
    cdp.close();
    await assert.rejects(pending, code("CDP_CLOSED"));
  });
});

describe("helpers", () => {
  it("redacts secrets from URLs", () => {
    assert.equal(redactUrl("https://u:p@a.test/x?token=1#f"), "https://a.test/x");
    assert.equal(redactUrl("data:text/html,secret"), "data:[redacted]");
  });

  it("classifies interactive elements", () => {
    assert.ok(isInteractive("div", { role: "button" }));
    assert.ok(!isInteractive("input", { type: "hidden" }));
    assert.ok(!isInteractive("div", {}));
  });

  it("bootstrap parses and adds no page global", () => {
    assert.doesNotThrow(() => new Function(BOOTSTRAP_SOURCE));
    assert.doesNotMatch(BOOTSTRAP_SOURCE, /window\.|globalThis/);
  });
});

describe("bootstrap behaviour (fake realm)", () => {
  const run = (readyState: string, firstChild: object | null) => {
    class FakeElement {
      attachShadow(init: unknown) {
        if (!init) throw new TypeError("init required");
        return { host: this };
      }
    }
    const native = FakeElement.prototype.attachShadow;
    const document = { readyState, body: { firstChild } };
    const install = () => new Function("Element", "document", BOOTSTRAP_SOURCE)(FakeElement, document);
    install();
    return { FakeElement, native, install };
  };

  it("keeps receiver, return value and exceptions; installs once", () => {
    const { FakeElement, native, install } = run("loading", null);
    const wrapper = FakeElement.prototype.attachShadow;
    assert.notEqual(wrapper, native);
    install();
    assert.equal(FakeElement.prototype.attachShadow, wrapper);
    const host = new FakeElement();
    assert.equal(host.attachShadow({ mode: "closed" }).host, host);
    assert.throws(() => host.attachShadow(undefined), { name: "TypeError" });
  });
});

describe("contracts", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  const snapshot = buildSnapshot("s1", "https://a.test/?q=1", emptyInspection());

  it("wire fields exist on the Python NEIAPageSnapshot", () => {
    const python = read("../../backend/app/aisl/neia_adapter.py");
    const body = python.split("class NEIAPageSnapshot:")[1].split("class ")[0];
    for (const key of Object.keys(toWire(snapshot, []))) {
      assert.match(body, new RegExp(`^    ${key}:`, "m"));
    }
  });

  it("snapshot keys match the JSON schema", () => {
    const schema = JSON.parse(read("../contracts/page-snapshot.schema.json"));
    assert.deepEqual(Object.keys(snapshot).sort(), [...schema.required].sort());
  });
});
