/**
 * Real handoff end-to-end on a real Chromium, against neia/tests/fixtures/otp-handoff.html served by
 * the loopback harness server: block -> handoff -> user acts in the page -> complete -> resume.
 *
 * The handoff is the real one (BrowserSession.handoff = LocalHandoff + HandoffController + ActionGate
 * + ActionEngine). Nothing about it is faked. Only the human is a script: it uses raw CDP input
 * (trusted mouse and text events) and never goes through NEIA's gate, like a person in the window.
 *
 * Skipped when no Chrome is found locally. The CI job fails on any `# SKIP`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { ActionEngine } from "../src/actions/engine.ts";
import type { ActionRequest, ActionResult } from "../src/actions/types.ts";
import type { CdpConnection } from "../src/cdp/connection.ts";
import { ActionGate, type HandoffNotice } from "../src/infra/handoff.ts";
import { findChrome } from "../src/infra/launcher.ts";
import { LocalHandoff } from "../src/infra/local-handoff.ts";
import { ProfileManager } from "../src/infra/profile.ts";
import { BrowserSession } from "../src/infra/session.ts";
import type { AuditSink, CapabilityPort, SecurityAuditEvent, SecurityBoundaryError } from "../src/security.ts";
import { startFixtureServer, type FixtureServer } from "./harness/server.ts";

let available = true;
try { findChrome(); } catch { available = false; }

/** Synthetic code. It is typed only by the "user" script and must never be seen anywhere else. */
const OTP = "604193";
const PAGE = "/otp-handoff.html";
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

interface PageState {
  href: string; log: string[]; verified: boolean; otpLength: number; note: string; out: string;
  active: string; html: string;
}

type Draft = ActionRequest extends infer R ? R extends ActionRequest ? Omit<R, "targetId"> : never : never;
const codeOf = (code: string) => (error: unknown) => (error as SecurityBoundaryError).code === code;

describe("real handoff end-to-end (browser)", { skip: !available, timeout: 180_000 }, () => {
  const root = mkdtempSync(join(tmpdir(), "neia-handoff-e2e-"));
  const events: SecurityAuditEvent[] = [];
  const notices: HandoffNotice[] = [];
  const results: ActionResult[] = [];
  /** Everything NEIA derived from the page: context captures (IR + wire) and perception snapshots. */
  const captured: unknown[] = [];
  let captures = 0;
  let server: FixtureServer;
  let origin = "";
  let tab = "";

  const audit: AuditSink = { write: async (event) => void events.push(event) };
  // CIMS has reviewed the fixture origin only.
  const capabilities: CapabilityPort = {
    resolve: async (asked, operation) => asked !== origin ? null : {
      providerRef: "p", origin: asked, automation: "allowed", route: "browser",
      allowedOperations: [operation], restrictedOperations: [], requiredAuthentication: [],
      humanSteps: [], limitations: [], reviewStatus: "reviewed",
    },
  };
  const session = new BrowserSession({
    userId: "tester", profileId: "handoff-e2e", profiles: new ProfileManager(root), headless: true,
    unsafeNoSandbox: process.env.NEIA_NO_SANDBOX === "1",
    extraArgs: ["--site-per-process"],
    onHandoff: (notice) => notices.push(notice),
    actions: { allowPrivateHosts: true, audit, capabilities },
  });

  const cdp = (): CdpConnection =>
    (session as unknown as { browser: { connection: CdpConnection } }).browser.connection;
  const pageSession = () => session.targets.page(tab).sessionId;
  const evaluate = async (expression: string) =>
    (await cdp().send("Runtime.evaluate", { expression, returnByValue: true }, pageSession())).result.value;
  const state = (): Promise<PageState> => evaluate(`(() => ({
    href: location.href, log: [...window.__log], verified: window.__verified,
    otpLength: document.getElementById("otp")?.value.length ?? -1,
    note: document.getElementById("note").value, out: document.getElementById("out").textContent,
    active: document.activeElement?.id ?? "", html: document.body.innerHTML,
  }))()`);
  const open = async () => {
    await session.navigate(tab, `${origin}${PAGE}`);
    await sleep(300);
  };
  const dashClicks = (s: PageState) => s.log.filter((entry) => entry.startsWith("click:dash"));

  // ---- the "user": trusted input straight into the page, not through NEIA -------------------
  const userClick = async (selector: string) => {
    const { x, y } = await evaluate(`(() => { const r = document.querySelector(${JSON.stringify(selector)})
      .getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
    const at = { x, y, button: "left", clickCount: 1 };
    await cdp().send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y }, pageSession());
    await cdp().send("Input.dispatchMouseEvent", { type: "mousePressed", ...at }, pageSession());
    await cdp().send("Input.dispatchMouseEvent", { type: "mouseReleased", ...at }, pageSession());
  };
  const userTypes = async (selector: string, text: string) => {
    await userClick(selector);
    await cdp().send("Input.insertText", { text }, pageSession());
  };

  // ---- NEIA side -------------------------------------------------------------------------------
  const act = async (request: Draft): Promise<ActionResult> => {
    const result = await session.actions.execute({ ...request, targetId: tab } as ActionRequest);
    results.push(result);
    return result;
  };
  const clickDash = (id: string, extra: object = {}): Draft =>
    ({ id, kind: "click", target: { query: { name: "Open dashboard" } }, timeoutMs: 1_500, ...extra }) as Draft;

  /** A second, independent handoff stack on the same real tab, only to get a short timeout. */
  const stack = (timeoutMs: number) => {
    const gate = new ActionGate();
    const engine = new ActionEngine(session, cdp(), session.targets, session.context,
      { allowPrivateHosts: true, audit, capabilities, gate });
    const handoff = new LocalHandoff({
      blocked: (id) => engine.blockedRequest(id), cdp: cdp(), targets: session.targets,
      context: session.context, gate, audit, notify: (notice) => notices.push(notice), timeoutMs,
    });
    const run = async (request: Draft): Promise<ActionResult> => {
      const result = await engine.execute({ ...request, targetId: tab } as ActionRequest);
      results.push(result);
      return result;
    };
    return { gate, handoff, run };
  };

  before(async () => {
    server = await startFixtureServer();
    origin = server.origin;
    await session.start();
    tab = await session.newTab();
    // Count and keep every capture, whoever asks (the action engine, the handoff, this test).
    const context = session.context;
    const real = context.capture.bind(context);
    context.capture = async (...args: Parameters<typeof real>) => {
      captures += 1;
      const result = await real(...args);
      captured.push(result);
      return result;
    };
  });
  after(async () => {
    await session.stop();
    await server?.close();
    rmSync(root, { recursive: true, force: true });
  });

  it("blocks, hands off, lets the user enter the OTP, resumes on a fresh inspection", async () => {
    await open();
    const stale = await session.context.capture(tab); // old snapshot: still has the OTP field
    const otpField = stale.ir.elements.find((e) => e.name === "Verification code");
    assert.ok(otpField, "fixture must show the OTP field");
    const pristine = await state();
    assert.deepEqual(pristine.log, []);

    // 1. BLOCK: every kind of dispatch is refused and the page is left exactly as it was.
    const blocked = await act(clickDash("otp-1"));
    assert.equal(blocked.failure?.code, "human_step_required", JSON.stringify(blocked.failure));
    assert.match(blocked.failure?.message ?? "", /^CHALLENGE_OTP/);
    assert.equal(blocked.dispatched, false);
    assert.equal(blocked.attempts, 1);
    assert.equal(blocked.escalate, "human");
    for (const [id, request] of [
      ["otp-fill", { kind: "fill", target: { query: { name: "Note" } }, text: "hello" }],
      ["otp-key", { kind: "press", key: "Tab" }],
    ] as const) {
      const other = await act({ id, ...request } as Draft);
      assert.equal(other.failure?.code, "human_step_required", `${id}: ${JSON.stringify(other.failure)}`);
      assert.equal(other.dispatched, false, id);
    }
    assert.deepEqual(await state(), pristine, "page state changed while the action was blocked");
    assert.ok(events.some((e) => e.reasonCode === "CHALLENGE_OTP" && e.outcome === "blocked"
      && e.correlationId === "otp-1"));

    // 2. HANDOFF starts and keeps NEIA out of the page.
    await session.handoff.begin("otp", "otp-1");
    assert.equal(session.handoff.state, "waiting_for_human");
    const begun = notices.find((n) => n.type === "handoff.begin" && n.correlationId === "otp-1");
    assert.equal(begun?.step, "otp");
    assert.equal(begun?.page?.origin, origin);
    assert.ok(begun?.page?.url.startsWith(`${origin}${PAGE}`) && !begun.page.url.includes("?"));
    assert.ok(events.some((e) => e.reasonCode === "HUMAN_STEP_REQUIRED" && e.outcome === "pending"));
    for (const [id, request] of [
      ["otp-2", clickDash("otp-2")],
      ["otp-3", { id: "otp-3", kind: "navigate", url: `${origin}/csp.html` }],
    ] as const) {
      const during = await act(request as Draft);
      assert.equal(during.failure?.code, "human_step_required", `${id}: ${JSON.stringify(during.failure)}`);
      assert.equal(during.dispatched, false, id);
    }
    assert.deepEqual(await state(), pristine, "page state changed during the handoff");

    // 3. The user types the code but has not submitted: the OTP field is still there, no resume.
    await userTypes("#otp", OTP);
    assert.equal((await state()).otpLength, OTP.length, "the user's typing must reach the page");
    // Captured while the code sits in the field: NEIA must not read it.
    await session.context.capture(tab);
    captured.push(await session.inspect(tab));
    await assert.rejects(session.handoff.complete(), codeOf("HUMAN_STEP_VERIFICATION_FAILED"));
    assert.equal(session.handoff.state, "failed");
    assert.ok(events.some((e) => e.reasonCode === "HUMAN_STEP_VERIFICATION_FAILED"));
    const early = await act(clickDash("otp-4"));
    assert.equal(early.failure?.code, "human_step_required");
    assert.equal(early.dispatched, false);
    assert.deepEqual(dashClicks(await state()), []);

    // 4. The user submits. NEIA verifies from the page alone and resumes.
    await session.handoff.begin("otp", "otp-1");
    await userClick("#verify");
    const submitted = await state();
    assert.equal(submitted.verified, true, "the page must have accepted the user's code");
    assert.deepEqual(dashClicks(submitted), [], "NEIA must not have clicked yet");
    const beforeComplete = captures;
    await session.handoff.complete();
    assert.equal(session.handoff.state, "resumed");
    assert.equal(notices.at(-1)?.type, "handoff.complete");
    assert.ok(events.some((e) => e.reasonCode === "HUMAN_STEP_VERIFIED" && e.outcome === "resumed"
      && e.correlationId === "otp-1"));

    // 5. Fresh inspect: complete() captured the page again, and that capture is the current one.
    assert.ok(captures > beforeComplete, "complete() did not re-inspect the page");
    const fresh = session.context.current(tab);
    assert.ok(fresh && fresh.revision > stale.ir.revision, "current snapshot is not newer than the old one");
    assert.ok(!fresh.elements.some((e) => e.name === "Verification code"));
    assert.ok(fresh.elements.some((e) => e.name === "Open dashboard"));
    // A reference taken from the old snapshot is refused, not silently reused.
    const old = await act({ id: "otp-5", kind: "click", target: { elementId: otpField.id } } as Draft);
    assert.equal(old.failure?.code, "stale_reference", JSON.stringify(old.failure));
    assert.equal(old.dispatched, false);

    // 6. The next action really runs, on its own fresh capture.
    const beforeAction = captures;
    const resumed = await act(clickDash("otp-1", { expect: { type: "text", includes: "Dashboard opened" } }));
    assert.equal(resumed.dispatched, true, JSON.stringify(resumed.failure));
    assert.equal(resumed.state, "verified", JSON.stringify(resumed.failure));
    assert.ok(resumed.timings.captures >= 1 && captures > beforeAction, "the action used no fresh capture");
    const end = await state();
    assert.deepEqual(dashClicks(end), ["click:dash:trusted"]);
    assert.ok(end.log.indexOf("submit:accepted") < end.log.indexOf("click:dash:trusted"),
      "the user's submit must come before NEIA's click");
    assert.equal(end.out, "Dashboard opened");
    assert.ok(!end.href.includes(OTP), "the code reached the URL");
  });

  it("denies and never resumes when the user does not finish before the timeout", async () => {
    await open();
    const { gate, handoff, run } = stack(1_500);
    const blocked = await run(clickDash("to-1"));
    assert.equal(blocked.failure?.code, "human_step_required", JSON.stringify(blocked.failure));
    await handoff.begin("otp", "to-1");
    assert.equal(handoff.state, "waiting_for_human");

    await sleep(2_200); // the user does nothing
    assert.equal(handoff.state, "failed");
    assert.ok(events.some((e) => e.reasonCode === "HANDOFF_TIMEOUT" && e.correlationId === "to-1"));
    assert.ok(notices.some((n) => n.correlationId === "to-1" && n.type === "handoff.state" && n.state === "failed"));

    // The user finishes too late: the page accepts the code, NEIA still does not resume.
    await userTypes("#otp", OTP);
    await userClick("#verify");
    assert.equal((await state()).verified, true);
    await assert.rejects(handoff.complete(), codeOf("HANDOFF_NOT_WAITING"));
    assert.equal(gate.isClosed, true);
    const after = await run(clickDash("to-2"));
    assert.equal(after.failure?.code, "human_step_required", JSON.stringify(after.failure));
    assert.equal(after.dispatched, false);
    assert.deepEqual(dashClicks(await state()), []);
    assert.ok(!events.some((e) => e.correlationId === "to-1" && e.reasonCode === "HUMAN_STEP_VERIFIED"));
    assert.ok(!notices.some((n) => n.correlationId === "to-1" && n.type === "handoff.complete"));
  });

  it("denies and never resumes when the handoff is cancelled", async () => {
    await open();
    const { gate, handoff, run } = stack(60_000);
    const blocked = await run(clickDash("cn-1"));
    assert.equal(blocked.failure?.code, "human_step_required", JSON.stringify(blocked.failure));
    await handoff.begin("otp", "cn-1");
    assert.equal(handoff.state, "waiting_for_human");

    handoff.stop(); // session stop / user cancel
    assert.equal(handoff.state, "failed");
    assert.ok(events.some((e) => e.reasonCode === "HANDOFF_SESSION_STOPPED" && e.correlationId === "cn-1"));

    await userTypes("#otp", OTP);
    await userClick("#verify");
    assert.equal((await state()).verified, true);
    await assert.rejects(handoff.complete(), codeOf("HANDOFF_NOT_WAITING"));
    await assert.rejects(handoff.begin("otp", "cn-1"), codeOf("HANDOFF_SESSION_STOPPED"));
    assert.equal(gate.isClosed, true);
    const after = await run(clickDash("cn-2"));
    assert.equal(after.failure?.code, "human_step_required", JSON.stringify(after.failure));
    assert.equal(after.dispatched, false);
    assert.deepEqual(dashClicks(await state()), []);
    assert.ok(!events.some((e) => e.correlationId === "cn-1" && e.reasonCode === "HUMAN_STEP_VERIFIED"));
    assert.ok(!notices.some((n) => n.correlationId === "cn-1" && n.type === "handoff.complete"));
  });

  it("the typed code is in no audit event, notice, action result or capture", () => {
    // Not vacuous: all of these were recorded, and the scan is over their JSON.
    assert.ok(events.length >= 10 && notices.length >= 3 && results.length >= 10 && captured.length >= 5,
      `${events.length} events, ${notices.length} notices, ${results.length} results, ${captured.length} captures`);
    const everything = JSON.stringify({ events, notices, results, captured });
    assert.ok(everything.includes("otp-1"), "scan must cover real records");
    assert.ok(!everything.includes(OTP), "the typed code leaked into NEIA output");
  });
});
