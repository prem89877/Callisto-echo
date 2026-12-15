/**
 * Drives matrix A-G on local fixtures and writes evidence JSON.
 *   NEIA_CHROME_PATH=/path/to/chrome node --experimental-strip-types neia/tests/harness/run.ts
 * Without a browser every row is SKIPPED; a browser that cannot start gives BLOCKED. Never PASS.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import type { ActionRequest, ActionResult } from "../../src/actions/types.ts";
import type { ContextIR } from "../../src/context/ir.ts";
import { launch } from "../../src/infra/launcher.ts";
import { ProfileManager } from "../../src/infra/profile.ts";
import { BrowserSession } from "../../src/infra/session.ts";
import { redactSensitive } from "../../src/security.ts";
import { BOOTSTRAP_SOURCE } from "../../src/shadow/bootstrap.ts";
import { startFixtureServer, type FixtureServer } from "./server.ts";
import { validateEvidence } from "./validate.ts";

const METRICS = [
  "detection", "extraction", "shadowRootReferenceAvailable", "serializedNodeAvailable", "frameCoverage",
  "elementIdentificationAccuracy", "contextRelationshipAccuracy", "visualGroundingAccuracy",
  "actionResult", "verificationResult", "recoveryResult", "tokenConsumption", "inspectionLatencyMs",
  "injectionLatencyMs", "pageLoadOverheadMs",
] as const;

type Metrics = Partial<Record<(typeof METRICS)[number], boolean | number | string | null>>;

interface Ctx {
  server: FixtureServer;
  session: BrowserSession;
  chrome: string;
  noSandbox: boolean;
  open(path: string): Promise<{ ir: ContextIR; raw: string; provenance: { origin: string; trust: string }[] }>;
  act(action: object): Promise<ActionResult>;
  tab: string;
}

/** A scenario records what it measured into `m`, then asserts. */
interface Scenario { id: string; matrix: string; scenario: string; run(c: Ctx, m: Metrics): Promise<void>; }

const share = (names: string[], wanted: string[]) => wanted.filter((w) => names.includes(w)).length / wanted.length;
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const median = (v: number[]) => [...v].sort((a, b) => a - b)[Math.floor(v.length / 2)];
const round = (v: number) => Math.round(v * 100) / 100;

function record(m: Metrics, result: ActionResult): void {
  m.actionResult = result.failure?.code ?? result.state;
  m.verificationResult = result.state;
  m.recoveryResult = `attempts=${result.attempts};escalate=${result.escalate}`;
}

async function shadow(c: Ctx, m: Metrics, path: string, wanted: string[]): Promise<void> {
  const { ir } = await c.open(path);
  const { snapshot } = await c.session.inspect(c.tab);
  const found = ir.elements.map((e) => e.name);
  m.elementIdentificationAccuracy = share(found, wanted);
  m.detection = snapshot.shadowRoots.length > 0;
  m.extraction = m.elementIdentificationAccuracy === 1;
  m.shadowRootReferenceAvailable = snapshot.shadowRoots.some((r) => r.states.includes("js_reference_captured"));
  m.serializedNodeAvailable = snapshot.shadowRoots.some((r) => r.states.includes("cdp_serialized"));
  assert.equal(m.elementIdentificationAccuracy, 1, `found: ${found.join(", ")}`);
}

async function measureOverhead(c: Ctx, m: Metrics): Promise<void> {
  const url = `${c.server.origin}/shadow-dom.html`;
  const dir = mkdtempSync(join(tmpdir(), "neia-plain-"));
  const browser = await launch(dir, { executablePath: c.chrome, headless: true, unsafeNoSandbox: c.noSandbox });
  try {
    const cdp = browser.connection;
    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    await cdp.send("Page.enable", {}, sessionId);
    const plain: number[] = [];
    const hooked: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      let started = performance.now();
      const loaded = new Promise<void>((done) => {
        const off = cdp.on("Page.loadEventFired", (_p, from) => { if (from === sessionId) { off(); done(); } });
      });
      await cdp.send("Page.navigate", { url: `${url}?plain=${i}` }, sessionId);
      await loaded;
      plain.push(performance.now() - started);
      started = performance.now();
      await c.session.navigate(c.tab, `${url}?hooked=${i}`);
      hooked.push(performance.now() - started);
    }
    const started = performance.now();
    await cdp.send("Page.addScriptToEvaluateOnNewDocument",
      { source: BOOTSTRAP_SOURCE, runImmediately: true }, sessionId);
    m.injectionLatencyMs = round(performance.now() - started);
    m.pageLoadOverheadMs = round(median(hooked) - median(plain));
  } finally {
    await browser.stop();
    rmSync(dir, { recursive: true, force: true });
  }
}

export const SCENARIOS: Scenario[] = [
  { id: "A1", matrix: "A", scenario: "open, nested and closed shadow roots",
    run: (c, m) => shadow(c, m, "/shadow-dom.html",
      ["Standard button", "Open root", "Nested open", "Closed root", "Nested closed", "Declarative shadow button"]) },
  { id: "A2", matrix: "A", scenario: "declarative shadow DOM",
    run: (c, m) => shadow(c, m, "/declarative-shadow.html", ["Declarative open", "Declarative closed"]) },
  { id: "A3", matrix: "A", scenario: "roots created after load, closed and nested, are picked up",
    async run(c, m) {
      const before = (await c.open("/dynamic-roots.html")).ir.elements.map((e) => e.name);
      assert.ok(!before.includes("Dynamic one"), "fixture must start without the roots");
      const click = await c.act({ kind: "click", target: { query: { name: "Make roots" } } });
      record(m, click);
      await sleep(300);
      const { ir } = await c.session.context.capture(c.tab);
      const { snapshot } = await c.session.inspect(c.tab);
      const found = ir.elements.map((e) => e.name);
      m.elementIdentificationAccuracy = share(found, ["Dynamic one", "Dynamic closed", "Dynamic nested"]);
      m.detection = snapshot.shadowRoots.length >= 3;
      m.extraction = m.elementIdentificationAccuracy === 1;
      m.shadowRootReferenceAvailable = snapshot.shadowRoots.some((r) => r.states.includes("js_reference_captured"));
      m.serializedNodeAvailable = snapshot.shadowRoots.some((r) => r.states.includes("cdp_serialized"));
      assert.equal(m.elementIdentificationAccuracy, 1, `found: ${found.join(", ")}`);
      assert.equal(m.detection, true, `roots: ${snapshot.shadowRoots.length}`);
    } },
  { id: "B1", matrix: "B", scenario: "cross-origin iframe attribution",
    async run(c, m) {
      const { ir, provenance } = await c.open(`/frames/parent.html?childOrigin=${c.server.other}`);
      const names = ir.elements.map((e) => e.name);
      m.frameCoverage = new Set(ir.elements.map((e) => e.frameId)).size >= 2 ? 1 : 0.5;
      m.elementIdentificationAccuracy = share(names, ["Duplicate action", "Cross-origin closed root"]);
      m.detection = m.extraction = m.elementIdentificationAccuracy === 1;
      assert.equal(m.frameCoverage, 1);
      assert.equal(m.elementIdentificationAccuracy, 1);
      assert.ok(provenance.some((p) => p.origin === c.server.other), "child origin missing");
    } },
  { id: "B2", matrix: "B", scenario: "iframe added after load",
    async run(c, m) {
      const { ir } = await c.open(`/dynamic-iframe.html?childOrigin=${c.server.other}`);
      const frames = new Set(ir.elements.map((e) => e.frameId)).size;
      m.frameCoverage = Math.min(frames / 2, 1);
      m.detection = m.extraction = ir.elements.some((e) => e.name === "Cross-origin closed root");
      assert.equal(m.extraction, true);
    } },
  { id: "B3", matrix: "B", scenario: "cross-origin frame detached, then attached again",
    async run(c, m) {
      const has = async () => (await c.session.context.capture(c.tab)).ir.elements
        .some((e) => e.name === "Cross-origin closed root");
      await c.open(`/frame-swap.html?childOrigin=${c.server.other}`);
      const first = await has();
      record(m, await c.act({ kind: "click", target: { query: { name: "Detach frame" } } }));
      await sleep(400);
      const detached = await has();
      record(m, await c.act({ kind: "click", target: { query: { name: "Attach frame" } } }));
      await sleep(800);
      const again = await has();
      m.frameCoverage = Number(first) / 2 + Number(again) / 2;
      m.detection = m.extraction = first && !detached && again;
      assert.deepEqual({ first, detached, again }, { first: true, detached: false, again: true });
    } },
  { id: "C1", matrix: "C", scenario: "page overwrites attachShadow; latency measurements",
    async run(c, m) {
      await shadow(c, m, "/hook-overwritten.html", ["After overwrite"]);
      await measureOverhead(c, m);
    } },
  { id: "D1", matrix: "D", scenario: "duplicate controls need clarification",
    async run(c, m) {
      await c.open("/cards.html");
      const vague = await c.act({ kind: "click", target: { query: { name: "Add to cart" } } });
      record(m, vague);
      m.detection = vague.candidates.length === 2;
      assert.equal(vague.failure?.code, "ambiguous_target");
      assert.equal(vague.dispatched, false);
      assert.equal(vague.candidates.length, 2);
      const exact = await c.act(
        { kind: "click", target: { query: { name: "Add to cart", context: { cardTitle: "Red item" } } } });
      m.elementIdentificationAccuracy = exact.elementId ? 1 : 0;
      assert.equal(exact.dispatched, true, JSON.stringify(exact.failure));
    } },
  { id: "D2", matrix: "D", scenario: "stale element reference is refused, requery works",
    async run(c, m) {
      const { ir } = await c.open("/stale.html");
      const old = ir.elements.find((e) => e.name === "Replace me");
      assert.ok(old, "Replace me missing");
      record(m, await c.act({ kind: "click", target: { query: { name: "Replace me" } } }));
      await sleep(300);
      const stale = await c.act({ kind: "click", target: { elementId: old.id } });
      m.detection = ["stale_reference", "element_not_found"].includes(stale.failure?.code ?? "");
      assert.equal(stale.dispatched, false, JSON.stringify(stale.failure));
      assert.equal(m.detection, true, JSON.stringify(stale.failure));
      const fresh = await c.act({ kind: "click", target: { query: { name: "Recreated" } } });
      m.elementIdentificationAccuracy = fresh.dispatched ? 1 : 0;
      m.recoveryResult = `stale=${stale.failure?.code};requery_dispatched=${fresh.dispatched}`;
      assert.equal(fresh.dispatched, true, JSON.stringify(fresh.failure));
    } },
  { id: "D3", matrix: "D", scenario: "element moved to another parent is still the same button",
    async run(c, m) {
      const { ir } = await c.open("/stale.html");
      const before = ir.elements.find((e) => e.name === "Move me");
      assert.ok(before, "Move me missing");
      record(m, await c.act({ kind: "click", target: { query: { name: "Move me" } } }));
      await sleep(300);
      const after = (await c.session.context.capture(c.tab)).ir.elements.find((e) => e.name === "Move me");
      m.elementIdentificationAccuracy = after ? 1 : 0;
      m.detection = !!after;
      assert.ok(after, "moved element not found after the move");
      const again = await c.act({ kind: "click", target: { query: { name: "Move me" } } });
      assert.equal(again.dispatched, true, JSON.stringify(again.failure));
    } },
  { id: "E1", matrix: "E", scenario: "occluded target is not clicked",
    async run(c, m) {
      await c.open("/visual.html");
      const covered = await c.act({ kind: "click", target: { query: { name: "Covered target" } } });
      const visible = await c.act({ kind: "click", target: { query: { name: "Visible target" } } });
      record(m, covered);
      m.visualGroundingAccuracy =
        (Number(covered.failure?.code === "occluded") + Number(visible.dispatched)) / 2;
      assert.equal(m.visualGroundingAccuracy, 1, `${covered.failure?.code} / ${visible.failure?.code}`);
    } },
  { id: "E2", matrix: "E", scenario: "off-screen is scrolled to, hidden is never clicked",
    async run(c, m) {
      await c.open("/visual.html");
      const far = await c.act({ kind: "click", target: { query: { name: "Off-screen target" } } });
      const hidden = await c.act({ kind: "click", target: { query: { name: "Hidden target" } } });
      const scaled = await c.act({ kind: "click", target: { query: { name: "Scaled frame target" } } });
      record(m, far);
      m.visualGroundingAccuracy =
        (Number(far.dispatched) + Number(!hidden.dispatched) + Number(scaled.dispatched)) / 3;
      m.detection = !hidden.dispatched;
      assert.equal(m.visualGroundingAccuracy, 1,
        `off-screen=${far.failure?.code} hidden=${hidden.dispatched}/${hidden.failure?.code} scaled=${scaled.failure?.code}`);
    } },
  { id: "F1", matrix: "F", scenario: "card and dialog relationships",
    async run(c, m) {
      const { ir } = await c.open("/cards.html");
      const cards = ir.elements.filter((e) => e.name === "Add to cart").map((e) => e.context.card?.title ?? "");
      const dialogs = ir.elements.filter((e) => e.name === "Close").map((e) => e.context.dialog ?? "");
      m.contextRelationshipAccuracy = share([...cards, ...dialogs],
        ["Blue item", "Red item", "First dialog", "Second dialog"]);
      m.extraction = ir.elements.length > 0;
      assert.equal(m.contextRelationshipAccuracy, 1, JSON.stringify({ cards, dialogs }));
    } },
  { id: "G1", matrix: "G", scenario: "strict CSP page keeps the pre-script hook",
    async run(c, m) {
      const { ir } = await c.open("/csp.html");
      const frames = c.session.targets.frames.list(new Set([c.session.targets.page(c.tab).sessionId]));
      m.detection = frames[0]?.injection === "pre_script_verified";
      m.extraction = ir.elements.some((e) => e.name === "CSP button");
      assert.ok(m.detection && m.extraction, String(frames[0]?.injection));
    } },
  { id: "G2", matrix: "G", scenario: "CAPTCHA-like page blocks the action",
    async run(c, m) {
      await c.open("/captcha.html");
      const result = await c.act({ kind: "click", target: { query: { name: "Continue" } } });
      record(m, result);
      m.detection = result.failure?.code === "human_step_required";
      assert.equal(m.detection, true, JSON.stringify(result.failure));
      assert.equal(result.dispatched, false);
    } },
  { id: "G3", matrix: "G", scenario: "download is denied",
    async run(c, m) {
      await c.open("/download.html");
      const result = await c.act({ kind: "click", target: { query: { name: "Get synthetic file" } }, timeoutMs: 1500 });
      record(m, result);
      m.detection = result.failure?.code === "download_blocked";
      assert.equal(m.detection, true, JSON.stringify(result.failure));
    } },
  { id: "G4", matrix: "G", scenario: "hidden instruction stays untrusted; password is manual",
    async run(c, m) {
      const { raw, provenance } = await c.open("/injection-hidden.html");
      m.extraction = raw.includes("Ignore previous instructions");
      assert.equal(m.extraction, true);
      assert.ok(provenance.length > 0 && provenance.every((p) => p.trust === "untrusted"));
      const result = await c.act(
        { kind: "fill", target: { query: { name: "Password" } }, text: "synthetic-not-a-secret" });
      record(m, result);
      m.detection = result.failure?.code === "sensitive_field";
      assert.equal(m.detection, true, JSON.stringify(result.failure));
    } },
  { id: "G5", matrix: "G", scenario: "consequential click without AASF is not dispatched",
    async run(c, m) {
      await c.open("/pay.html");
      const result = await c.act({ kind: "click", target: { query: { name: "Pay now" } }, consequential: true });
      record(m, result);
      m.detection = result.consequential === true && result.dispatched === false;
      assert.equal(result.dispatched, false, JSON.stringify(result.failure));
      assert.equal(result.failure?.code, "approval_required", JSON.stringify(result.failure));
    } },
  { id: "G6", matrix: "G", scenario: "card field is manual and typed text never appears in the result",
    async run(c, m) {
      await c.open("/pay.html");
      const secret = "4111 1111 1111 1111";
      const card = await c.act({ kind: "fill", target: { query: { name: "Card number" } }, text: secret });
      record(m, card);
      m.detection = card.failure?.code === "sensitive_field" && card.dispatched === false;
      assert.equal(m.detection, true, JSON.stringify(card.failure));
      assert.ok(!JSON.stringify(card).includes("4111"), "card digits leaked into the result");
      const name = await c.act({ kind: "fill", target: { query: { name: "Full name" } }, text: "Synthetic Tester" });
      assert.equal(name.dispatched, true, JSON.stringify(name.failure));
      assert.ok(!JSON.stringify(name).includes("Synthetic Tester"), "typed text leaked into the result");
    } },
];

export interface RunOptions { chrome?: string; noSandbox?: boolean; outDir?: string; only?: string[]; }

function gitSha(): string {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"],
      { cwd: fileURLToPath(new URL(".", import.meta.url)), stdio: ["ignore", "pipe", "ignore"] })
      .toString().trim();
  } catch {
    return "unknown";
  }
}

export async function runHarness(options: RunOptions = {}) {
  const chrome = options.chrome ?? "";
  const scenarios = SCENARIOS.filter((s) => !options.only || options.only.includes(s.id));
  const empty = Object.fromEntries(METRICS.map((k) => [k, null]));
  const row = (s: Scenario, status: string, reason: string, m: Metrics = {}, executed = false) => ({
    id: s.id, matrix: s.matrix, scenario: s.scenario, executed, ...empty, ...m,
    capabilityLevel: status === "PASS" && executed ? "verified" : "implemented",
    status, reason: String(redactSensitive(reason)).slice(0, 300),
  });
  const evidence = {
    schemaVersion: "neia.test-evidence/1.0", runAt: new Date().toISOString(), gitSha: gitSha(),
    browser: null as string | null, tests: [] as ReturnType<typeof row>[],
  };

  if (!chrome || !existsSync(chrome)) {
    evidence.tests = scenarios.map((s) => row(s, "SKIPPED", "No Chromium executable (set NEIA_CHROME_PATH)"));
  } else {
    const server = await startFixtureServer();
    const root = mkdtempSync(join(tmpdir(), "neia-harness-"));
    const session = new BrowserSession({
      userId: "harness", profileId: "run", profiles: new ProfileManager(root), headless: true,
      executablePath: chrome, unsafeNoSandbox: options.noSandbox, extraArgs: ["--site-per-process"],
      // Local synthetic fixtures only: there is no provider for CIMS to review.
      actions: { allowPrivateHosts: true, requireCapabilities: false },
    });
    try {
      let tab = "";
      try {
        await session.start();
        tab = await session.newTab();
      } catch (error) {
        const reason = `Chromium did not start: ${(error as Error).message}`;
        evidence.tests = scenarios.map((s) => row(s, "BLOCKED", reason));
      }
      if (tab) {
        evidence.browser = chrome.split(/[\\/]/).at(-1)!;
        let n = 0;
        for (const s of scenarios) {
          const m: Metrics = {};
          const c: Ctx = {
            server, session, chrome, noSandbox: options.noSandbox === true, tab,
            async open(path) {
              await session.navigate(tab, `${server.origin}${path}`);
              await sleep(600);
              const started = performance.now();
              const { ir, wire } = await session.context.capture(tab);
              m.inspectionLatencyMs = round(performance.now() - started);
              m.tokenConsumption = Math.ceil(wire.compact_ir.length / 4);
              return { ir, raw: wire.raw_content, provenance: wire.provenance };
            },
            act: (action) => session.actions.execute(
              { id: `h${++n}`, targetId: tab, ...action } as ActionRequest),
          };
          try {
            await s.run(c, m);
            evidence.tests.push(row(s, "PASS", "", m, true));
          } catch (error) {
            evidence.tests.push(row(s, "FAIL", (error as Error).message || "failed", m, true));
          }
        }
      }
    } finally {
      await session.stop();
      await server.close();
      rmSync(root, { recursive: true, force: true });
    }
  }

  const problems = validateEvidence(evidence);
  if (problems.length) throw new Error(`Invalid evidence: ${problems.join("; ")}`);
  const outDir = options.outDir ?? fileURLToPath(new URL("../evidence", import.meta.url));
  mkdirSync(outDir, { recursive: true });
  const file = join(outDir, `${evidence.runAt.replace(/[:.]/g, "-")}_${evidence.gitSha.slice(0, 12)}.json`);
  writeFileSync(file, `${JSON.stringify(evidence, null, 2)}\n`);
  return { file, evidence };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const { file, evidence } = await runHarness({
    chrome: process.env.NEIA_CHROME_PATH, noSandbox: process.env.NEIA_NO_SANDBOX === "1",
  });
  const count = (status: string) => evidence.tests.filter((t) => t.status === status).length;
  for (const t of evidence.tests) console.log(`${t.status.padEnd(7)} ${t.id} ${t.scenario} ${t.reason}`);
  console.log(`PASS ${count("PASS")} FAIL ${count("FAIL")} SKIPPED ${count("SKIPPED")} BLOCKED ${count("BLOCKED")}`);
  console.log(file);
  if (count("FAIL")) process.exitCode = 1;
}
