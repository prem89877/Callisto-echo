/**
 * neia.bridge/1: newline-delimited JSON over stdio between Python (parent) and NEIA (child).
 * Input is validated here because requests are built from model-produced plans.
 */
import type { ActionRequest, TargetQuery } from "../actions/types.ts";
import {
  SecurityBoundaryError, type AASFApprovalReceipt, type AASFPort, type AuditSink,
  type CapabilityPort, type CIMSOperationCapability,
} from "../security.ts";

export const PROTOCOL = "neia.bridge/1";
export const MAX_LINE = 1_000_000;
const MAX_TIMEOUT_MS = 120_000;

export class BridgeError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "BridgeError";
    this.code = code;
  }
}

type Json = Record<string, unknown>;

const bad = (message: string): never => {
  throw new BridgeError("INVALID_PARAMS", message);
};

export function object(value: unknown, what: string): Json {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Json : bad(`${what} must be an object`);
}

export function text(value: unknown, what: string, allowEmpty = false): string {
  return typeof value === "string" && (allowEmpty || value) && value.length <= 100_000
    ? value : bad(`${what} must be a string`);
}

const KINDS = ["click", "fill", "type", "select", "press", "scroll", "navigate", "wait",
  "dialog", "new_tab", "switch_tab", "close_tab"];
const KEYS = ["Enter", "Tab", "Escape", "Backspace", "Delete", "Space", "Home", "End",
  "PageUp", "PageDown", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight"];
const QUERY_STRINGS = ["role", "name", "tag", "frameId"];

function query(value: unknown): TargetQuery {
  const q = object(value, "query");
  for (const key of QUERY_STRINGS) if (q[key] !== undefined) text(q[key], key, true);
  if (q.match !== undefined && q.match !== "exact" && q.match !== "contains") bad("bad match");
  if (q.nth !== undefined && !(Number.isInteger(q.nth) && (q.nth as number) >= 0)) bad("bad nth");
  if (q.context !== undefined) {
    for (const v of Object.values(object(q.context, "context"))) text(v, "context value", true);
  }
  return q as TargetQuery;
}

function expectation(value: unknown): void {
  const e = object(value, "expect");
  if (e.present !== undefined && typeof e.present !== "boolean") bad("bad present");
  if (e.type === "url" || e.type === "text") text(e.includes, "includes");
  else if (e.type === "element") query(e.query);
  else if (e.type === "state") object(e.states, "states");
  else bad("unknown expectation");
}

export function actionRequest(value: unknown): ActionRequest {
  const r = object(value, "request");
  text(r.id, "id");
  text(r.targetId, "targetId");
  const kind = text(r.kind, "kind");
  if (!KINDS.includes(kind)) bad("unknown kind");
  if (r.consequential !== undefined && r.consequential !== true) bad("consequential may only be true");
  const timeout = r.timeoutMs;
  if (timeout !== undefined
    && !(typeof timeout === "number" && timeout >= 0 && timeout <= MAX_TIMEOUT_MS)) bad("bad timeoutMs");
  if (r.expect !== undefined) expectation(r.expect);
  if (r.target !== undefined) {
    const target = object(r.target, "target");
    if ("elementId" in target) text(target.elementId, "elementId");
    else query(target.query);
  } else if (["click", "fill", "type", "select"].includes(kind)) bad(`${kind} needs a target`);
  if (kind === "fill" || kind === "type") text(r.text, "text", true);
  if (kind === "select") {
    if (!Array.isArray(r.values)) bad("values must be a list");
    for (const v of r.values as unknown[]) text(v, "value", true);
  }
  if (kind === "press" && !KEYS.includes(r.key as string)) bad("unknown key");
  if (kind === "navigate") text(r.url, "url");
  if (kind === "new_tab" && r.url !== undefined) text(r.url, "url");
  if (kind === "wait" && r.expect === undefined) bad("wait needs expect");
  if (kind === "dialog" && typeof r.accept !== "boolean") bad("accept must be a boolean");
  if (kind === "scroll" && r.deltaY !== undefined && !Number.isFinite(r.deltaY)) bad("bad deltaY");
  return r as unknown as ActionRequest;
}

// ---- Node -> Python requests (CIMS / AASF / audit) ---------------------------------------------

export interface UpstreamTimeouts { capabilityMs: number; approvalMs: number; verifyMs: number; }
export const UPSTREAM_TIMEOUTS: UpstreamTimeouts = {
  capabilityMs: 10_000, approvalMs: 300_000, verifyMs: 10_000,
};
const UPSTREAM_CODE = /^(CIMS|AASF)_[A-Z_]{1,64}$/;

/**
 * Requests NEIA sends to its Python parent. Every failure (timeout, error reply, malformed reply,
 * closed session) rejects, and the callers treat a rejection as a denial.
 */
export class UpstreamRequests {
  private sequence = 0;
  private closed = false;
  private readonly pending = new Map<string, (reply: Json | null) => void>();
  private readonly send: (message: object) => void;

  constructor(send: (message: object) => void) {
    this.send = send;
  }

  request(method: string, params: object, timeoutMs: number, failCode: string): Promise<unknown> {
    if (this.closed) return Promise.reject(new SecurityBoundaryError(`${failCode}_SESSION_STOPPED`));
    const id = `up-${++this.sequence}`;
    return new Promise((resolve, reject) => {
      const finish = (reply: Json | null, reason = "SESSION_STOPPED") => {
        clearTimeout(timer);
        this.pending.delete(id);
        if (!reply) return reject(new SecurityBoundaryError(`${failCode}_${reason}`));
        if (reply.error !== undefined) {
          const code = (reply.error as Json | null)?.code;
          return reject(new SecurityBoundaryError(
            typeof code === "string" && UPSTREAM_CODE.test(code) ? code : `${failCode}_ERROR`,
          ));
        }
        if (!("result" in reply)) return reject(new SecurityBoundaryError(`${failCode}_MALFORMED`));
        resolve(reply.result);
      };
      const timer = setTimeout(() => finish(null, "TIMEOUT"), timeoutMs);
      this.pending.set(id, finish);
      this.send({ id, method, params });
    });
  }

  /** Replies for unknown or already-finished ids are ignored. */
  settle(id: string, reply: Json): void {
    this.pending.get(id)?.(reply);
  }

  open(): void {
    this.closed = false;
  }

  /** Denies everything in flight and anything requested until the next open(). */
  close(): void {
    this.closed = true;
    for (const finish of [...this.pending.values()]) finish(null);
  }
}

const strings = (value: unknown) => Array.isArray(value) && value.every((v) => typeof v === "string");

function capability(value: unknown): CIMSOperationCapability | null {
  if (value === null) return null;
  const c = value as Json;
  const lists = ["allowedOperations", "restrictedOperations", "requiredAuthentication",
    "humanSteps", "limitations"];
  const names = ["providerRef", "origin", "automation", "route", "reviewStatus"];
  if (typeof value !== "object" || Array.isArray(value)
    || !names.every((key) => typeof c[key] === "string") || !lists.every((key) => strings(c[key]))) {
    throw new SecurityBoundaryError("CIMS_LOOKUP_MALFORMED");
  }
  return c as unknown as CIMSOperationCapability;
}

function receipt(value: unknown): AASFApprovalReceipt {
  const decision = (value as Json | null)?.decision;
  if (typeof value !== "object" || Array.isArray(value)
    || !["approved", "denied", "expired", "pending"].includes(decision as string)) {
    throw new SecurityBoundaryError("AASF_REQUEST_MALFORMED");
  }
  return value as unknown as AASFApprovalReceipt;
}

/** CIMS and AASF ports backed by the Python parent. NEIA decides nothing here. */
export function bridgePorts(
  upstream: UpstreamRequests,
  send: (message: object) => void,
  timeouts: UpstreamTimeouts = UPSTREAM_TIMEOUTS,
): { capabilities: CapabilityPort; aasf: AASFPort; audit: AuditSink } {
  return {
    capabilities: {
      resolve: async (origin, operation) => capability(await upstream.request(
        "capability.request", { origin, operation }, timeouts.capabilityMs, "CIMS_LOOKUP",
      )),
    },
    aasf: {
      requestApproval: async (request) => receipt(await upstream.request(
        "aasf.request", { request }, timeouts.approvalMs, "AASF_REQUEST",
      )),
      verifyReceipt: async (held, request) => {
        const result = await upstream.request(
          "aasf.verify", { receipt: held, request }, timeouts.verifyMs, "AASF_VERIFY",
        );
        return (result as Json | null)?.valid === true;
      },
    },
    // A notification: no id, no reply, so it can never delay or block an action.
    audit: { write: async (event) => send({ method: "audit.event", params: { event } }) },
  };
}
