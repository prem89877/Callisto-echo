import { test } from "node:test";
import assert from "node:assert/strict";
import { ActionGate, HandoffController, type HandoffNotice } from "../src/infra/handoff.ts";
import type { PageSignals } from "../src/infra/challenge.ts";

const tick = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup(timeoutMs = 1000) {
  const signals: PageSignals = { url: "https://a.test/pay?otp=839201#x", title: "Your OTP is 839201", frameUrls: [],
    captchaWidget: false, antiBotMarker: false, otpField: true, passwordField: false };
  const world = { signals, identity: "button:pay", origin: "https://a.test", cspBlocked: false, captured: 0,
    slow: undefined as Promise<void> | undefined, slowIntent: undefined as Promise<void> | undefined };
  const gate = new ActionGate();
  const notices: HandoffNotice[] = [];
  const events: unknown[] = [];
  const handoff = new HandoffController({
    gate, timeoutMs,
    audit: { write: async (e) => void events.push(e) },
    notify: (n) => notices.push(n),
    page: {
      inspect: async () => world.cspBlocked
        ? { status: "csp_blocked", reason: "CSP_BLOCKED" } : { status: "ok", signals: { ...world.signals } },
      intent: async () => { await world.slowIntent; return { origin: world.origin, identity: world.identity }; },
      capture: async () => { world.captured++; await world.slow; },
    },
  });
  return { world, gate, handoff, notices, events };
}

test("full flow, and no secret in notices or audit", async () => {
  const { world, gate, handoff, notices, events } = setup();
  await handoff.begin("otp", "r1");
  assert.throws(() => gate.assertOpen(), /HANDOFF_ACTIVE/);
  assert.equal(notices[0].page!.url, "https://a.test/pay");
  world.signals.otpField = false;
  await handoff.complete();
  gate.assertOpen();
  assert.equal(world.captured, 1);
  assert.equal(notices.at(-1)!.type, "handoff.complete");
  assert.doesNotMatch(JSON.stringify([notices, events]), /839201/);
  assert.equal(handoff.complete.length, 0);
});

test("verify false keeps the gate closed", async () => {
  const { gate, handoff } = setup();
  await handoff.begin("otp", "r1");
  await assert.rejects(handoff.complete(), /VERIFICATION_FAILED/);
  assert.equal(gate.isClosed, true);
});

test("manual_review without an expected-state check never verifies", async () => {
  const { world, gate, handoff } = setup();
  world.signals.otpField = false;
  await handoff.begin("manual_review", "r1");
  await assert.rejects(handoff.complete());
  assert.equal(gate.isClosed, true);
});

test("changed target is rejected, also after a retry", async () => {
  const { world, gate, handoff } = setup();
  await handoff.begin("otp", "r1");
  await assert.rejects(handoff.complete());
  world.identity = "button:delete";
  await handoff.begin("otp", "r1");
  world.signals.otpField = false;
  await assert.rejects(handoff.complete());
  assert.equal(gate.isClosed, true);
});

test("origin change during handoff is rejected", async () => {
  const { world, gate, handoff } = setup();
  await handoff.begin("otp", "r1");
  world.signals.otpField = false;
  world.origin = "https://b.test";
  await assert.rejects(handoff.complete());
  assert.equal(gate.isClosed, true);
});

test("double begin is refused", async () => {
  const { handoff } = setup();
  await handoff.begin("otp", "r1");
  await assert.rejects(handoff.begin("otp", "r2"), /ALREADY_ACTIVE/);
  handoff.stop();
});

test("blocked inspection cannot begin or verify", async () => {
  const { world, gate, handoff } = setup();
  world.cspBlocked = true;
  await assert.rejects(handoff.begin("otp", "r1"), /PAUSE_FAILED/);
  assert.equal(gate.isClosed, true);
});

test("timeout denies the request", async () => {
  const { gate, handoff, notices } = setup(10);
  await handoff.begin("otp", "r1");
  await tick(40);
  assert.equal(handoff.state, "failed");
  assert.equal(notices.at(-1)!.state, "failed");
  await assert.rejects(handoff.complete(), /NOT_WAITING/);
  assert.equal(gate.isClosed, true);
});

test("session stop during verification never reopens the gate", async () => {
  const { world, gate, handoff, notices } = setup();
  await handoff.begin("otp", "r1");
  world.signals.otpField = false;
  let release!: () => void;
  world.slow = new Promise((r) => { release = r; });
  const done = handoff.complete();
  await tick(5);
  handoff.stop();
  release();
  await assert.rejects(done);
  assert.equal(gate.isClosed, true);
  assert.ok(notices.every((n) => n.type !== "handoff.complete"));
  await assert.rejects(handoff.begin("otp", "r2"), /SESSION_STOPPED/);
});

test("a remaining CAPTCHA blocks an otp step", async () => {
  const { world, gate, handoff } = setup();
  await handoff.begin("otp", "r1");
  world.signals.otpField = false;
  world.signals.captchaWidget = true;
  await assert.rejects(handoff.complete());
  assert.equal(gate.isClosed, true);
});

test("stop during the final intent check never reopens the gate", async () => {
  const { world, gate, handoff } = setup();
  await handoff.begin("otp", "r1");
  world.signals.otpField = false;
  let release!: () => void;
  world.slowIntent = new Promise((r) => { release = r; });
  const done = handoff.complete();
  await tick(5);
  handoff.stop();
  release();
  await assert.rejects(done);
  assert.equal(gate.isClosed, true);
});
