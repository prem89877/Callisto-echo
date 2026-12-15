/* eslint-disable @typescript-eslint/no-explicit-any -- loose CDP and protocol fakes */
import { test } from "node:test";
import assert from "node:assert/strict";
import { detectChallenges, inspectPage, type PageSignals } from "../src/infra/challenge.ts";
import { DownloadGuard } from "../src/infra/downloads.ts";

const base: PageSignals = { url: "https://a.test/", title: "Shop", frameUrls: [], captchaWidget: false,
  antiBotMarker: false, otpField: false, passwordField: false };
const found = (p: Partial<PageSignals>) => detectChallenges({ ...base, ...p });

test("challenge detection", () => {
  assert.deepEqual(found({}), []);
  assert.deepEqual(found({ documentStatus: 403 }), []);
  assert.deepEqual(found({ documentStatus: 429 }), []);
  assert.deepEqual(found({ frameUrls: ["https://www.google.com/recaptcha/api2/anchor?size=normal"] }), ["captcha"]);
  assert.deepEqual(found({ frameUrls: ["https://www.google.com/recaptcha/api2/anchor?size=invisible"] }), []);
  assert.deepEqual(found({ frameUrls: ["https://hcaptcha.com.evil.test/x"] }), []);
  assert.deepEqual(found({ title: "Just a moment..." }), ["anti_bot"]);
  assert.deepEqual(found({ documentStatus: 403, captchaWidget: true }), ["captcha", "anti_bot"]);
  assert.deepEqual(found({ otpField: true }), ["otp"]);
});

test("CSP, failure and malformed replies are never reported as ok", async () => {
  const csp = await inspectPage({ send: async () => ({ exceptionDetails: {
    text: "Uncaught", exception: { description: "EvalError: violates Content Security Policy" } } }) });
  assert.equal(csp.status, "csp_blocked");
  const dead = await inspectPage({ send: async () => { throw new Error("target closed secret=abc"); } });
  assert.deepEqual(dead, { status: "failed", reason: "INSPECTION_FAILED" });
  assert.equal((await inspectPage({ send: async () => ({}) })).status, "failed");
});

function fakeCdp(rejectPolicy = false) {
  const calls: [string, any][] = [];
  const listeners = new Map<string, (p: any) => void>();
  return { calls, listeners,
    send: async (m: string, p?: any) => {
      calls.push([m, p]);
      if (rejectPolicy && m === "Browser.setDownloadBehavior") throw new Error("unsupported");
      return {};
    },
    on: (m: string, l: (p: any) => void) => { listeners.set(m, l); return () => void listeners.delete(m); },
  };
}

test("downloads are denied, cancelled, audited once and leak no URL or file name", async () => {
  const cdp = fakeCdp();
  const events: unknown[] = [];
  const guard = new DownloadGuard(cdp, { write: async (e) => void events.push(e) });
  await guard.enable();
  assert.equal(cdp.calls[0][1].behavior, "deny");
  const mark = guard.mark();
  const ev = { guid: "g1", url: "https://a.test/f?token=SECRETTOKEN", suggestedFilename: "salary.pdf" };
  cdp.listeners.get("Browser.downloadWillBegin")!(ev);
  cdp.listeners.get("Page.downloadWillBegin")!(ev);
  assert.deepEqual(guard.blockedSince(mark), [{ code: "download_blocked", origin: "https://a.test" }]);
  assert.ok(cdp.calls.some(([m]) => m === "Browser.cancelDownload"));
  assert.equal(events.length, 1);
  assert.doesNotMatch(JSON.stringify([events, guard.blocked]), /SECRETTOKEN|salary/);
});

test("enable fails closed when Chrome rejects the deny policy", async () => {
  const cdp = fakeCdp(true);
  await assert.rejects(new DownloadGuard(cdp).enable());
  assert.equal(cdp.listeners.size, 0);
});
