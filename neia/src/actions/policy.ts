/** Deterministic safety rules: risk class, sensitive fields, navigation targets. */
import type { ActionKind, FailureCode, KeyName } from "./types.ts";

/** Name-based heuristic (English + some Hindi). Form submission is detected structurally too. */
const RISKY =
  /\b(pay|payment|buy|purchase|order|checkout|check out|confirm|book|reserve|cancel|delete|remove|send|submit|transfer|withdraw|subscribe|unsubscribe|donate|place|sign|accept|agree|authori[sz]e|approve|publish|post)\b/i;
const RISKY_HI = /(भुगतान|खरीद|ऑर्डर|हटाएं|भेजें|पुष्टि|रद्द)/;
const SECRET_NAME = /\b(password|passcode|otp|one[- ]time|cvv|cvc|card ?number|pin)\b/i;
const SECRET_AUTOCOMPLETE = /(^|\s)(cc-[a-z-]+|one-time-code|current-password|new-password)(\s|$)/i;

export interface FieldFacts {
  type: string;
  autocomplete: string;
  inForm: boolean;
  submits: boolean;
}

export function isSensitiveField(facts: FieldFacts, name: string): boolean {
  return facts.type === "password" || SECRET_AUTOCOMPLETE.test(facts.autocomplete)
    || SECRET_NAME.test(name);
}

export function isConsequential(
  kind: ActionKind, names: string[], facts: FieldFacts | null, key?: KeyName,
): boolean {
  const activates = kind === "click" || (kind === "press" && (key === "Enter" || key === "Space"));
  if (!activates) return false;
  // Without a probed element the key goes wherever focus is: assume the worst.
  if (!facts) return true;
  if (facts.submits || (key === "Enter" && facts.inForm)) return true;
  return names.some((name) => RISKY.test(name) || RISKY_HI.test(name));
}

function privateHost(host: string): boolean {
  const name = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (name === "localhost" || /\.(localhost|local|internal)$/.test(name)) return true;
  if (name.includes(":")) return /^(::1?$|f[cd]|fe[89ab]|::ffff:)/.test(name);
  const ip = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(name);
  if (!ip) return false;
  const [a, b] = [Number(ip[1]), Number(ip[2])];
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

/** Literal-host SSRF guard. DNS rebinding is NOT covered (no name resolution here). */
export function navigationProblem(value: string, allowPrivateHosts = false): FailureCode | null {
  if (value === "about:blank") return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "invalid_request";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return "navigation_blocked";
  if (url.username || url.password) return "navigation_blocked";
  return !allowPrivateHosts && privateHost(url.hostname) ? "navigation_blocked" : null;
}
