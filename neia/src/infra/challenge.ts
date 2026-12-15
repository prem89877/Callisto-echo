/**
 * Challenge detection and inspection outcome. Detect and report only:
 * nothing here solves, clicks, hides or evades a challenge, and no input value is read.
 */
import type { CdpPayload } from "../cdp/connection.ts";

export type ChallengeKind = "captcha" | "anti_bot" | "otp" | "authentication";

export interface PageSignals {
  url: string;
  title: string;
  documentStatus?: number;
  frameUrls: string[];
  /** Booleans from PROBE_EXPRESSION. */
  captchaWidget: boolean;
  antiBotMarker: boolean;
  otpField: boolean;
  passwordField: boolean;
}

export type InspectionOutcome =
  | { status: "ok"; signals: PageSignals }
  | { status: "csp_blocked" | "failed"; reason: string };

export interface ProbeCdp {
  send(method: string, params?: Record<string, unknown>, sessionId?: string): Promise<CdpPayload>;
}

/** Fixed expression, never built from page data. Returns presence flags and iframe URLs only. */
export const PROBE_EXPRESSION = `(() => {
  const shown = (s) => [...document.querySelectorAll(s)].some((e) => {
    const r = e.getBoundingClientRect(), c = getComputedStyle(e);
    return r.width > 1 && r.height > 1 && c.visibility !== "hidden" && c.display !== "none";
  });
  return {
    url: location.href, title: document.title,
    status: performance.getEntriesByType("navigation")[0]?.responseStatus,
    frameUrls: [...document.querySelectorAll("iframe")].filter((f) => {
      const r = f.getBoundingClientRect();
      return r.width > 1 && r.height > 1 && getComputedStyle(f).visibility !== "hidden";
    }).map((f) => f.src),
    captchaWidget: shown(".g-recaptcha:not([data-size=invisible]), .h-captcha, .cf-turnstile, #px-captcha"),
    antiBotMarker: shown("#challenge-form, #challenge-running, #cf-challenge-running"),
    otpField: shown('input[autocomplete="one-time-code"], input[name*="otp" i], input[id*="otp" i]'),
    passwordField: shown('input[type="password"]'),
  };
})()`;

const CSP = /content security policy|unsafe-eval|trustedscript|trusted type|evalerror/i;

/**
 * A blocked or failed probe is reported as such; it is never turned into "no challenge".
 * The probe runs in the page's world (a page that breaks it is not inspectable) and again in an
 * isolated world, where page overrides of DOM APIs cannot hide a challenge. Either one counts.
 */
export async function inspectPage(cdp: ProbeCdp, sessionId?: string): Promise<InspectionOutcome> {
  const page = await probe(cdp, sessionId);
  if (page.status !== "ok") return page;
  let contextId: number;
  try {
    const { frameTree } = await cdp.send("Page.getFrameTree", {}, sessionId);
    const world = await cdp.send("Page.createIsolatedWorld",
      { frameId: frameTree.frame.id, worldName: "neia-probe" }, sessionId);
    contextId = world.executionContextId;
    if (typeof contextId !== "number") return failure("no isolated world");
  } catch (error) {
    return failure(String((error as Error)?.message ?? error));
  }
  const isolated = await probe(cdp, sessionId, contextId);
  if (isolated.status !== "ok") return isolated;
  const [a, b] = [page.signals, isolated.signals];
  return {
    status: "ok",
    signals: {
      ...b,
      frameUrls: [...new Set([...a.frameUrls, ...b.frameUrls])],
      captchaWidget: a.captchaWidget || b.captchaWidget,
      antiBotMarker: a.antiBotMarker || b.antiBotMarker,
      otpField: a.otpField || b.otpField,
      passwordField: a.passwordField || b.passwordField,
    },
  };
}

async function probe(cdp: ProbeCdp, sessionId?: string, contextId?: number): Promise<InspectionOutcome> {
  let reply: CdpPayload;
  try {
    reply = await cdp.send("Runtime.evaluate", {
      expression: PROBE_EXPRESSION, returnByValue: true,
      ...(contextId === undefined ? {} : { contextId }),
    }, sessionId);
  } catch (error) {
    return failure(String((error as Error)?.message ?? error));
  }
  if (reply?.exceptionDetails) {
    const d = reply.exceptionDetails;
    return failure(`${d.text ?? ""} ${d.exception?.description ?? ""}`);
  }
  const v = reply?.result?.value;
  if (!v || typeof v.url !== "string" || !Array.isArray(v.frameUrls)) return failure("malformed probe reply");
  return {
    status: "ok",
    signals: {
      url: v.url,
      title: String(v.title ?? ""),
      documentStatus: typeof v.status === "number" ? v.status : undefined,
      frameUrls: v.frameUrls.filter((u: unknown) => typeof u === "string"),
      captchaWidget: v.captchaWidget === true,
      antiBotMarker: v.antiBotMarker === true,
      otpField: v.otpField === true,
      passwordField: v.passwordField === true,
    },
  };
}

/**
 * Probes the page and its out-of-process frames as one result. The first session is the page.
 * Any session that cannot be probed makes the whole result not ok.
 */
export async function inspectFamily(cdp: ProbeCdp, sessionIds: readonly string[]): Promise<InspectionOutcome> {
  let page: PageSignals | undefined;
  for (const sessionId of sessionIds) {
    const outcome = await inspectPage(cdp, sessionId);
    if (outcome.status !== "ok") return outcome;
    const s = outcome.signals;
    if (!page) { page = s; continue; }
    page.frameUrls.push(...s.frameUrls);
    page.captchaWidget ||= s.captchaWidget;
    page.antiBotMarker ||= s.antiBotMarker;
    page.otpField ||= s.otpField;
    page.passwordField ||= s.passwordField;
  }
  return page ? { status: "ok", signals: page } : { status: "failed", reason: "INSPECTION_FAILED" };
}

function failure(text: string): InspectionOutcome {
  // The raw error text is not forwarded: it can echo page content.
  return CSP.test(text)
    ? { status: "csp_blocked", reason: "CSP_BLOCKED" }
    : { status: "failed", reason: "INSPECTION_FAILED" };
}

function isCaptchaFrame(raw: string): boolean {
  let u: URL;
  try { u = new URL(raw); } catch { return false; }
  const host = u.hostname;
  const on = (d: string) => host === d || host.endsWith(`.${d}`);
  if ((on("google.com") || on("recaptcha.net")) && u.pathname.startsWith("/recaptcha/")) {
    return u.searchParams.get("size") !== "invisible";
  }
  return on("hcaptcha.com") || on("challenges.cloudflare.com") || on("arkoselabs.com")
    || on("funcaptcha.com") || on("captcha-delivery.com");
}

const CHALLENGE_TITLE = /^(just a moment|attention required|verify(ing)? (that )?you are (a )?human|are you a robot|security check)\b/i;

export function detectChallenges(s: PageSignals): ChallengeKind[] {
  const found = new Set<ChallengeKind>();
  if (s.captchaWidget || s.frameUrls.some(isCaptchaFrame)) found.add("captcha");
  const marked = s.antiBotMarker || CHALLENGE_TITLE.test(s.title.trim());
  // A 403/429 alone is an ordinary error; it counts only together with a challenge marker.
  if (marked || ((s.documentStatus === 403 || s.documentStatus === 429) && found.has("captcha"))) {
    found.add("anti_bot");
  }
  if (s.otpField) found.add("otp");
  if (s.passwordField) found.add("authentication");
  return [...found];
}
