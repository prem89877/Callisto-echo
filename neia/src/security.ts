/**
 * Prompt 4/5 security boundary contracts.
 * NEIA transports provenance and enforces browser-local guardrails; AISL detects injection;
 * AASF authorizes; CIMS owns provider capability decisions; IARE interprets outcomes.
 */

export type RiskLevel = "low" | "medium" | "high" | "critical";
export type AutomationStatus = "allowed" | "restricted" | "manual_only" | "prohibited" | "unknown";
export type HumanStep = "otp" | "captcha" | "authentication" | "manual_review" | "other";
export interface BrowserProvenance {
  sourceId: string; origin: string; frameId: string; capturedAt: string;
  contentKind: "visible_text" | "accessibility" | "dom_attribute" | "document";
  trust: "untrusted"; taint: string[];
}
export interface AISLSignal { sourceId: string; provenance: BrowserProvenance[]; }
export interface CIMSOperationCapability {
  providerRef: string; origin: string; automation: AutomationStatus;
  allowedOperations: string[]; restrictedOperations: string[];
  requiredAuthentication: string[]; route: "api" | "browser" | "manual" | "unsupported";
  humanSteps: HumanStep[]; limitations: string[]; policyReference?: string; reviewedAt?: string;
  reviewStatus: "reviewed" | "pending" | "expired";
}
export interface CapabilityPort { resolve(origin: string, operation: string): Promise<CIMSOperationCapability | null>; }
export interface AASFApprovalRequest {
  requestId: string; action: string; origin: string; risk: RiskLevel;
  targetFingerprint: string; summary: string;
}
export interface AASFApprovalReceipt {
  decision: "approved" | "denied" | "expired" | "pending"; approvalId: string;
  requestId: string; policyVersion: string; approvedAt?: string; expiresAt?: string;
  targetFingerprint: string; authorizationRef: string;
}
export interface AASFPort {
  requestApproval(request: AASFApprovalRequest): Promise<AASFApprovalReceipt>;
  verifyReceipt(receipt: AASFApprovalReceipt, request: AASFApprovalRequest): Promise<boolean>;
}
export interface SecurityAuditEvent {
  id: string; at: string; category: "capability" | "approval" | "handoff" | "secret" | "policy_block" | "session";
  outcome: "allowed" | "blocked" | "pending" | "resumed" | "failed";
  origin?: string; operation?: string; reasonCode: string; correlationId: string;
  details?: Record<string, string | number | boolean>;
}
export interface AuditSink { write(event: SecurityAuditEvent): Promise<void>; }
export interface HumanHandoffPort {
  pause(reason: string): Promise<void>;
  presentState(): Promise<{ origin: string; title: string; url: string }>;
  resume(): Promise<void>; verify(step: HumanStep): Promise<boolean>; reinspect(): Promise<void>;
  /** True only if the originally intended action still matches the re-inspected page. */
  revalidateIntent(): Promise<boolean>;
}
export type HandoffState = "idle" | "paused" | "waiting_for_human" | "verifying" | "resumed" | "failed";

export class SecurityBoundaryError extends Error {
  readonly code: string;
  /** Set only for CIMS_HUMAN_STEP_REQUIRED: the steps CIMS says the user must do first. */
  readonly humanSteps?: HumanStep[];
  constructor(code: string, humanSteps?: HumanStep[]) {
    super(code); this.code = code; this.name = "SecurityBoundaryError";
    if (humanSteps) this.humanSteps = humanSteps;
  }
}

function normalizeHttpOrigin(raw: string, errorCode: string): string {
  if (typeof raw !== "string" || !raw.trim()) throw new SecurityBoundaryError(errorCode);
  let parsed: URL;
  try { parsed = new URL(raw); } catch { throw new SecurityBoundaryError(errorCode); }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.origin === "null") {
    throw new SecurityBoundaryError(errorCode);
  }
  return parsed.origin;
}

/** Fire-and-forget: an audit sink can neither fail nor delay the operation it records. */
export function emitAudit(sink: AuditSink | undefined, ...event: Parameters<typeof auditEvent>): void {
  if (!sink) return;
  try {
    void sink.write(auditEvent(...event)).catch(() => {});
  } catch { /* a synchronous sink failure is ignored too */ }
}

/** Audit records deliberately exclude page text, input values, headers, cookies and bodies. */
export function auditEvent(category: SecurityAuditEvent["category"], outcome: SecurityAuditEvent["outcome"],
  reasonCode: string, correlationId: string, extra: Pick<SecurityAuditEvent, "origin" | "operation" | "details"> = {}): SecurityAuditEvent {
  const safeOrigin = extra.origin
    ? provenanceFor({
        sourceId: "audit",
        origin: extra.origin,
        frameId: "unknown",
        capturedAt: new Date().toISOString(),
        contentKind: "document",
      }).origin
    : undefined;
  const safeDetails = extra.details
    ? redactSensitive(extra.details) as Record<string, string | number | boolean>
    : undefined;
  return {
    id: globalThis.crypto.randomUUID(),
    at: new Date().toISOString(),
    category,
    outcome,
    reasonCode: String(reasonCode).slice(0, 128),
    correlationId: String(correlationId).slice(0, 128),
    ...(safeOrigin ? { origin: safeOrigin } : {}),
    ...(extra.operation ? { operation: String(extra.operation).slice(0, 128) } : {}),
    ...(safeDetails ? { details: safeDetails } : {}),
  };
}

export function provenanceFor(input: Omit<BrowserProvenance, "trust" | "taint"> & { taint?: string[] }): BrowserProvenance {
  let origin = "null";
  let opaque = true;
  try {
    const parsed = new URL(input.origin);
    if ((parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.origin !== "null") {
      origin = parsed.origin;
      opaque = false;
    }
  } catch { /* opaque origin */ }
  const extraTaint = opaque ? ["opaque-origin"] : [];
  return {
    ...input,
    origin,
    trust: "untrusted",
    taint: [...new Set([...(input.taint ?? []), "web-content", ...extraTaint])],
  };
}

/** AISL owns injection detection/classification; NEIA only forwards provenance and taint. */
export function toAISLSignal(sourceId: string, provenance: BrowserProvenance[]): AISLSignal {
  return { sourceId, provenance: provenance.map((item) => ({ ...item, taint: [...item.taint] })) };
}

export function assertCapability(
  capability: CIMSOperationCapability | null,
  origin: string,
  operation: string,
  expectedRoute: "browser" | "api" = "browser",
  options: { humanStepsDone?: boolean } = {},
): CIMSOperationCapability {
  // Check order is mirrored exactly in backend/app/neia/security.py (validate_cims_decision).
  if (!capability || typeof capability !== "object") throw new SecurityBoundaryError("CIMS_CAPABILITY_MISSING");
  if (typeof operation !== "string" || !operation.trim()) throw new SecurityBoundaryError("CIMS_OPERATION_BLOCKED");
  const expectedOrigin = normalizeHttpOrigin(origin, "CIMS_REVIEW_REQUIRED");
  const capabilityOrigin = normalizeHttpOrigin(capability.origin, "CIMS_REVIEW_REQUIRED");
  if (capabilityOrigin !== expectedOrigin || capability.reviewStatus !== "reviewed") {
    throw new SecurityBoundaryError("CIMS_REVIEW_REQUIRED");
  }
  // Anything that is not an explicit "allowed" (prohibited, manual_only, restricted, unknown, junk)
  // means the user must take the manual route.
  if (capability.automation !== "allowed" || (capability.route !== "api" && capability.route !== "browser")) {
    throw new SecurityBoundaryError("CIMS_MANUAL_REQUIRED");
  }
  if (capability.route !== expectedRoute) {
    throw new SecurityBoundaryError(expectedRoute === "browser" ? "CIMS_ROUTE_NOT_BROWSER" : "CIMS_ROUTE_NOT_API");
  }
  if (
    !Array.isArray(capability.allowedOperations) ||
    !Array.isArray(capability.restrictedOperations) ||
    !capability.allowedOperations.includes(operation) ||
    capability.restrictedOperations.includes(operation)
  ) {
    throw new SecurityBoundaryError("CIMS_OPERATION_BLOCKED");
  }
  if (!Array.isArray(capability.humanSteps)) throw new SecurityBoundaryError("CIMS_HUMAN_STEP_REQUIRED");
  // humanStepsDone is set only by the engine, after a verified local handoff for these exact steps.
  if (capability.humanSteps.length > 0 && options.humanStepsDone !== true) {
    throw new SecurityBoundaryError("CIMS_HUMAN_STEP_REQUIRED", [...capability.humanSteps]);
  }
  return capability;
}

export async function targetFingerprint(origin: string, operation: string, identity: string): Promise<string> {
  const normalized = normalizeHttpOrigin(origin, "CIMS_REVIEW_REQUIRED");
  const payload = new TextEncoder().encode(JSON.stringify([normalized, operation, identity]));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", payload);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

const ISO_TZ_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/i;

/** AASF is the only authorization source; receipts are bound to the exact request and target. */
export async function obtainAASFApproval(port: AASFPort, request: AASFApprovalRequest): Promise<AASFApprovalReceipt> {
  if (
    !request ||
    typeof request.requestId !== "string" || !request.requestId.trim() ||
    typeof request.targetFingerprint !== "string" || !request.targetFingerprint.trim() ||
    typeof request.action !== "string" || !request.action.trim() ||
    typeof request.origin !== "string" || !request.origin.trim()
  ) {
    throw new SecurityBoundaryError("AASF_RECEIPT_MISMATCH");
  }
  const receipt = await port.requestApproval(request);
  if (!receipt || typeof receipt !== "object") throw new SecurityBoundaryError("AASF_APPROVAL_DENIED");
  if (receipt.decision === "pending") throw new SecurityBoundaryError("AASF_APPROVAL_PENDING");
  if (receipt.decision === "expired") throw new SecurityBoundaryError("AASF_APPROVAL_EXPIRED");
  if (receipt.decision !== "approved") throw new SecurityBoundaryError("AASF_APPROVAL_DENIED");
  if (receipt.requestId !== request.requestId || receipt.targetFingerprint !== request.targetFingerprint) {
    throw new SecurityBoundaryError("AASF_RECEIPT_MISMATCH");
  }
  if (typeof receipt.authorizationRef !== "string" || !receipt.authorizationRef.trim()) {
    throw new SecurityBoundaryError("AASF_RECEIPT_INVALID");
  }
  if (typeof receipt.expiresAt !== "string" || !ISO_TZ_TIMESTAMP.test(receipt.expiresAt.trim())) {
    throw new SecurityBoundaryError("AASF_RECEIPT_INVALID");
  }
  const expiresMs = Date.parse(receipt.expiresAt.trim());
  if (!Number.isFinite(expiresMs)) throw new SecurityBoundaryError("AASF_RECEIPT_INVALID");
  if (expiresMs <= Date.now()) throw new SecurityBoundaryError("AASF_APPROVAL_EXPIRED");
  if (!await port.verifyReceipt(receipt, request)) throw new SecurityBoundaryError("AASF_APPROVAL_DENIED");
  return receipt;
}

/** Local-browser handoff. OTP/CAPTCHA is entered by the user in Chrome, never in NEIA/chat. */
export class LocalBrowserHandoff {
  state: HandoffState = "idle"; private pendingStep?: HumanStep; private correlationId?: string;
  private readonly port: HumanHandoffPort; private readonly audit?: AuditSink;
  constructor(port: HumanHandoffPort, audit?: AuditSink) { this.port = port; this.audit = audit; }

  private async safeAudit(event: SecurityAuditEvent): Promise<void> {
    try { await this.audit?.write(event); } catch { /* never let audit sink break handoff guardrails */ }
  }

  async begin(step: HumanStep, correlationId: string): Promise<void> {
    if (["paused", "waiting_for_human", "verifying"].includes(this.state)) {
      throw new SecurityBoundaryError("HANDOFF_ALREADY_ACTIVE");
    }
    try {
      this.state = "paused";
      await this.port.pause(`Human action required: ${step}`);
      const page = await this.port.presentState();
      const safeOrigin = provenanceFor({
        sourceId: "handoff",
        origin: page.origin,
        frameId: "main",
        capturedAt: new Date().toISOString(),
        contentKind: "document",
      }).origin;
      await this.safeAudit(auditEvent("handoff", "pending", "HUMAN_STEP_REQUIRED", correlationId, { origin: safeOrigin }));
      this.state = "waiting_for_human";
      this.pendingStep = step;
      this.correlationId = correlationId;
    } catch {
      this.state = "failed";
      this.pendingStep = undefined;
      this.correlationId = undefined;
      await this.safeAudit(auditEvent("handoff", "failed", "HANDOFF_PAUSE_FAILED", correlationId));
      throw new SecurityBoundaryError("HANDOFF_PAUSE_FAILED");
    }
  }

  async complete(): Promise<void> {
    if (this.state !== "waiting_for_human" || !this.pendingStep || !this.correlationId) {
      throw new SecurityBoundaryError("HANDOFF_NOT_WAITING");
    }
    const step = this.pendingStep;
    const cid = this.correlationId;
    this.state = "verifying";
    try {
      if (!await this.port.verify(step)) throw new Error("unverified");
      await this.port.reinspect();
      // Resume only if the originally intended action is still what the re-inspected page shows.
      if (!await this.port.revalidateIntent()) throw new Error("intent_changed");
      await this.port.resume();
      this.state = "resumed";
      await this.safeAudit(auditEvent("handoff", "resumed", "HUMAN_STEP_VERIFIED", cid));
    } catch {
      this.state = "failed";
      await this.safeAudit(auditEvent("handoff", "failed", "HUMAN_STEP_VERIFICATION_FAILED", cid));
      throw new SecurityBoundaryError("HUMAN_STEP_VERIFICATION_FAILED");
    } finally {
      this.pendingStep = undefined;
      this.correlationId = undefined;
    }
  }
}

/** Long, unambiguous secret names: matched anywhere in the key with separators removed. */
const LONG_SECRET_KEY = /password|passwd|passphrase|secret|cookie|credential|authorization|apikey|accesskey|privatekey|cardnumber|onetime|sessionid/;
/** Short names are matched as whole words only, so "footprint" or "pincode" are not secrets. */
const SHORT_SECRET_WORDS = new Set(["otp", "pin", "cvv", "cvc", "jwt", "pwd", "passcode", "bearer", "csrf", "xsrf"]);
/** "token" alone is a secret; "tokenCount" / "inputTokens" (usage metrics) are not. */
const TOKEN_QUALIFIERS = new Set([
  "access", "refresh", "auth", "id", "session", "csrf", "xsrf", "bearer", "api", "secret",
  "security", "reset", "verification", "login", "oauth", "sso", "jwt",
]);
const BEARER_VALUE = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi;
const JWT_VALUE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;
/** Digits are redacted only next to a secret-ish word, never as a bare 6-digit number. */
const OTP_CONTEXT = /\b(otp|one[- ]time(?: (?:pass)?code)?|verification code|security code|passcode|pin|cvv|cvc)\b([^0-9\r\n]{0,24})(\d{3,8})\b/gi;
/** "password=hunter2", "otp: 123456" inside free text such as error messages and URLs. */
const INLINE_SECRET = /\b(password|passwd|pwd|passcode|secret|otp|pin|cvv|cvc|api[_-]?key|(?:access|refresh|auth|session|csrf)[_-]?token)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)/gi;
const CARD_VALUE = /\b(?:\d[ -]?){12,18}\d\b/g;
const COOKIE_HEADER = /\b((?:set-)?cookie\s*:\s*)[^\r\n]+/gi;
/** "password is hunter2": prose form of INLINE_SECRET. */
const PROSE_SECRET = /\b(password|passcode)(\s+is\s+)([^\s,;&]+)/gi;

function keyWords(key: string): string[] {
  return key.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

function luhn(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return digits.length >= 13 && digits.length <= 19 && sum % 10 === 0;
}

export function isSecretKey(key: string): boolean {
  if (!key) return false;
  if (LONG_SECRET_KEY.test(key.toLowerCase().replace(/[^a-z0-9]/g, ""))) return true;
  const words = keyWords(key);
  if (words.some((w) => SHORT_SECRET_WORDS.has(w))) return true;
  return words.some((w, i) => w === "token" && (words.length === 1 || (i > 0 && TOKEN_QUALIFIERS.has(words[i - 1]))));
}

function redactString(value: string, key: string): string {
  if (/^\d{4,8}$/.test(value.trim()) && keyWords(key).some((w) => w === "code" || w === "passcode")) {
    return "[REDACTED]";
  }
  return value
    .replace(COOKIE_HEADER, (_m, name: string) => `${name}[REDACTED]`)
    .replace(BEARER_VALUE, "[REDACTED]")
    .replace(JWT_VALUE, "[REDACTED]")
    .replace(INLINE_SECRET, (_m, name: string, sep: string) => `${name}${sep}[REDACTED]`)
    .replace(PROSE_SECRET, (_m, name: string, sep: string) => `${name}${sep}[REDACTED]`)
    .replace(OTP_CONTEXT, (_m, word: string, gap: string) => `${word}${gap}[REDACTED]`)
    .replace(CARD_VALUE, (m) => (luhn(m.replace(/[ -]/g, "")) ? "[REDACTED]" : m))
    .slice(0, 2000);
}

/** Redact by field name and value pattern; usage metrics (tokenCount, latencyMs) are preserved. */
export function redactSensitive(value: unknown, key = "", seen = new WeakSet<object>()): unknown {
  if (isSecretKey(key)) return "[REDACTED]";
  if (typeof value === "string") return redactString(value, key);
  if (value instanceof Error) {
    return { name: value.name, message: redactSensitive(value.message, "", seen) };
  }
  if (value && typeof value === "object") {
    if (seen.has(value)) return "[CIRCULAR]";
    seen.add(value);
    try {
      if (Array.isArray(value)) return value.map((item) => redactSensitive(item, "", seen));
      return Object.fromEntries(
        Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, redactSensitive(v, k, seen)]),
      );
    } finally {
      seen.delete(value);
    }
  }
  return value;
}

export function classifySecurityFailure(code: string): "block" | "human" | "retry" | "record" {
  if (/HANDOFF|OTP|HUMAN_STEP|APPROVAL_PENDING/.test(code)) return "human";
  if (/CIMS_|AASF_|CREDENTIAL|CROSS_ORIGIN|CSP|ANTI_BOT|CAPTCHA|SENSITIVE/.test(code)) return "block";
  if (/TIMEOUT|CDP_CLOSED|FRAME_DETACHED/.test(code)) return "retry";
  return "record";
}