/**
 * Real pages that attack the challenge probe on a real Chromium: one makes it throw, one makes it
 * lie. In both cases nothing may be dispatched. Fixtures come from the loopback harness server.
 * Skipped when no Chrome is found locally. The CI job fails on any `# SKIP`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import type { ActionRequest, ActionResult } from "../src/actions/types.ts";
import type { CdpConnection } from "../src/cdp/connection.ts";
import { inspectPage } from "../src/infra/challenge.ts";
import { findChrome } from "../src/infra/launcher.ts";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";
import type { AuditSink, CapabilityPort, SecurityAuditEvent, SecurityBoundaryError } from "../src/security.ts";
import { startFixtureServer, type FixtureServer } from "./harness/server.ts";

let available = true;
try { findChrome(); } catch { available = false; }

type Draft = ActionRequest extends infer R ? R extends ActionRequest ? Omit<R, "targetId"> : never : never;
const codeOf = (code: string) => (error: unknown) => (error as SecurityBoundaryError).code === code;
const click = (id: string): Draft =>
  ({ id, kind: "click", target: { query: { name: "Open dashboard" } }, timeoutMs: 1_500 }) as Draft;

describe("pages that attack the challenge probe (browser)", { skip: !available, timeout: 120_000 }, () => {
  const root = mkdtempSync(join(tmpdir(), "neia-probe-"));
  const events: SecurityAuditEvent[] = [];
  let server: FixtureServer;
  let tab = "";

  const audit: AuditSink = { write: async (event) => void events.push(event) };
  const capabilities: CapabilityPort = {
    resolve: async (asked, operation) => ({
      providerRef: "p", origin: asked, automation: "allowed", route: "browser",
      allowedOperations: [operation], restrictedOperations: [], requiredAuthentication: [],
      humanSteps: [], limitations: [], reviewStatus: "reviewed",
    }),
  };
  const session = new BrowserSession({
    userId: "tester", profileId: "probe-failure", profiles: new ProfileManager(root), headless: true,
    unsafeNoSandbox: process.env.NEIA_NO_SANDBOX === "1",
    actions: { allowPrivateHosts: true, audit, capabilities },
  });

  const cdp = (): CdpConnection =>
    (session as unknown as { browser: { connection: CdpConnection } }).browser.connection;
  const pageSession = () => session.targets.page(tab).sessionId;
  /** Events the page itself saw. Any input NEIA dispatched would be in here. */
  const pageLog = async (): Promise<string[]> => (await cdp().send("Runtime.evaluate",
    { expression: "window.__log", returnByValue: true }, pageSession())).result.value;
  const act = (request: Draft): Promise<ActionResult> =>
    session.actions.execute({ ...request, targetId: tab } as ActionRequest);

  before(async () => {
    server = await startFixtureServer();
    await session.start();
    tab = await session.newTab();
  });
  after(async () => {
    await session.stop();
    await server?.close();
    rmSync(root, { recursive: true, force: true });
  });

  it("a probe broken by the page blocks every action, records why and stays blocked", async () => {
    await session.navigate(tab, `${server.origin}/probe-broken.html`);
    assert.deepEqual(await inspectPage(cdp(), pageSession()),
      { status: "failed", reason: "INSPECTION_FAILED" }, "the page must really break the probe");

    for (const [id, request] of [
      ["pb-click", click("pb-click")],
      ["pb-fill", { id: "pb-fill", kind: "fill", target: { query: { name: "Note" } }, text: "hello" }],
      ["pb-key", { id: "pb-key", kind: "press", key: "Tab" }],
    ] as const) {
      const result = await act(request as Draft);
      assert.equal(result.failure?.code, "human_step_required", `${id}: ${JSON.stringify(result.failure)}`);
      assert.match(result.failure?.message ?? "", /^INSPECTION_FAILED/, id);
      assert.equal(result.dispatched, false, id);
      assert.equal(result.escalate, "human", id);
      assert.ok(events.some((e) => e.correlationId === id && e.category === "policy_block"
        && e.outcome === "blocked" && e.reasonCode === "INSPECTION_FAILED"), `${id}: no evidence`);
    }

    // Manual route: a handoff cannot verify such a page either, so the gate stays closed.
    await assert.rejects(session.handoff.begin("otp", "pb-click"), codeOf("HANDOFF_PAUSE_FAILED"));
    assert.equal(session.handoff.state, "failed");
    assert.ok(events.some((e) => e.correlationId === "pb-click" && e.reasonCode === "HANDOFF_PAUSE_FAILED"));
    const later = await act(click("pb-later"));
    assert.equal(later.failure?.code, "human_step_required", JSON.stringify(later.failure));
    assert.equal(later.dispatched, false);
    assert.deepEqual(await pageLog(), [], "input reached the page");
  });

  it("a page that lies to the probe cannot hide its OTP step", async () => {
    // The gate of the first test stays closed for its session by design, so restart.
    await session.stop();
    await session.start();
    tab = await session.newTab(`${server.origin}/probe-spoofed.html`);

    const outcome = await inspectPage(cdp(), pageSession());
    assert.equal(outcome.status, "ok", JSON.stringify(outcome));
    assert.equal(outcome.status === "ok" && outcome.signals.otpField, true, "the OTP field was hidden");

    const result = await act(click("ps-click"));
    assert.equal(result.failure?.code, "human_step_required", JSON.stringify(result.failure));
    assert.match(result.failure?.message ?? "", /^CHALLENGE_OTP/);
    assert.equal(result.dispatched, false);
    assert.ok(events.some((e) => e.correlationId === "ps-click" && e.reasonCode === "CHALLENGE_OTP"));
    assert.deepEqual(await pageLog(), [], "input reached the page");
  });
});
