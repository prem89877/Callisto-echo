/**
 * neia.bridge/1 server loop, independent of process stdio so it can be tested with fake streams.
 * Browser policy comes from the environment set at spawn time, never from a request.
 */
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import type { ActionOptions } from "../actions/engine.ts";
import type { ApprovalDecision } from "../agent/ports.ts";
import { NeiaError } from "../errors.ts";
import { ProfileManager } from "../infra/profile.ts";
import { BrowserSession } from "../infra/session.ts";
import { redactSensitive, SecurityBoundaryError, type HumanStep } from "../security.ts";
import {
  actionRequest, BridgeError, bridgePorts, MAX_LINE, object, PROTOCOL, text, UPSTREAM_TIMEOUTS,
  UpstreamRequests, type UpstreamTimeouts,
} from "./protocol.ts";

const APPROVAL_TIMEOUT_MS = 300_000;

/** Steps whose completion can be judged from the page. */
const HANDOFF_STEPS: readonly string[] = ["captcha", "otp", "authentication"];

type SessionOptions = ConstructorParameters<typeof BrowserSession>[0];

export interface ServeOptions {
  input: Readable;
  output: Writable;
  env: Record<string, string | undefined>;
  /** Tests replace the browser session; production always uses BrowserSession. */
  createSession?: (options: SessionOptions) => BrowserSession;
  timeouts?: UpstreamTimeouts;
  /** Called once after the input closes and the session has stopped. */
  onClose?: () => void;
}

export function serve(options: ServeOptions): { shutdown(): Promise<void> } {
  const { env } = options;
  const send = (message: object) => void options.output.write(`${JSON.stringify(message)}\n`);
  const upstream = new UpstreamRequests(send);
  const ports = bridgePorts(upstream, send, options.timeouts ?? UPSTREAM_TIMEOUTS);
  const createSession = options.createSession ?? ((o: SessionOptions) => new BrowserSession(o));

  let session: BrowserSession | undefined;
  let approvalId = 0;
  const approvals = new Map<string, (decision: ApprovalDecision) => void>();

  /** Legacy dev path only. Anything but an explicit "approved" from Python is a denial. */
  function requestApproval(summary: string): Promise<ApprovalDecision> {
    const id = `approval-${++approvalId}`;
    return new Promise((resolve) => {
      const finish = (decision: ApprovalDecision) => {
        clearTimeout(timer);
        approvals.delete(id);
        resolve(decision);
      };
      const timer = setTimeout(() => finish("denied"), APPROVAL_TIMEOUT_MS);
      approvals.set(id, finish);
      send({ id, method: "approval.request", params: { summary } });
    });
  }

  function actionOptions(): ActionOptions {
    const enforceCims = env.NEIA_REQUIRE_CAPABILITIES !== "0";
    const legacy = env.NEIA_ALLOW_LEGACY_APPROVALS === "1";
    return {
      allowPrivateHosts: env.NEIA_ALLOW_PRIVATE_HOSTS === "1",
      // Default is fail closed: CIMS and AASF are asked through Python. The two dev flags
      // remove the corresponding port; nothing a request says can do that.
      ...(enforceCims ? { capabilities: ports.capabilities } : {}),
      ...(legacy
        ? { approvals: { request: requestApproval }, allowLegacyApprovals: true }
        : { aasf: ports.aasf }),
      requireCapabilities: enforceCims,
      audit: ports.audit,
    };
  }

  function running(): BrowserSession {
    if (!session || session.state !== "running") {
      throw new BridgeError("NOT_RUNNING", "Start a session first");
    }
    return session;
  }

  async function stop(): Promise<void> {
    upstream.close();
    for (const finish of [...approvals.values()]) finish("denied");
    await session?.stop();
    session = undefined;
  }

  async function dispatch(method: string, params: Record<string, unknown>): Promise<unknown> {
    switch (method) {
      case "session.start": {
        if (session) throw new BridgeError("ALREADY_RUNNING", "A session already exists");
        const next = createSession({
          userId: text(params.userId, "userId"),
          profileId: text(params.profileId, "profileId"),
          profiles: env.NEIA_PROFILE_ROOT ? new ProfileManager(env.NEIA_PROFILE_ROOT) : undefined,
          headless: params.headless === true,
          unsafeNoSandbox: env.NEIA_NO_SANDBOX === "1",
          actions: actionOptions(),
          onHandoff: (notice) => send({
            method: "handoff.notice", params: { notice: redactSensitive(notice) },
          }),
        });
        session = next;
        upstream.open();
        try {
          await next.start();
        } catch (error) {
          session = undefined;
          throw error;
        }
        return { protocol: PROTOCOL };
      }
      case "session.stop":
        await stop();
        return {};
      case "tab.new":
        return { targetId: await running().newTab() };
      case "context.capture": {
        const query = params.query === undefined ? undefined : text(params.query, "query", true);
        const { wire, ambiguous } = await running().context.capture(
          text(params.targetId, "targetId"), { query },
        );
        return { wire, ambiguous };
      }
      case "action.execute": {
        const live = running();
        const request = actionRequest(params.request);
        const result = await live.actions.execute(request);
        // A blocked human step starts the local handoff here, so the user is told at once and
        // the gate is closed before anything else can run. Python then only calls handoff.complete.
        if (result.failure?.code === "human_step_required" && env.NEIA_AUTO_HANDOFF !== "0") {
          const step = live.actions.blockedRequest(request.id)?.step;
          if (step && HANDOFF_STEPS.includes(step)) {
            await live.handoff.begin(step, request.id).catch(() => {});
          }
        }
        return result;
      }
      // No parameter carries a user value: the user types only in the browser.
      case "handoff.begin": {
        const step = text(params.step, "step");
        if (!HANDOFF_STEPS.includes(step)) throw new BridgeError("INVALID_PARAMS", "Unknown step");
        await running().handoff.begin(step as HumanStep, text(params.requestId, "requestId"));
        return {};
      }
      case "handoff.complete":
        await running().handoff.complete();
        return {};
      default:
        throw new BridgeError("UNKNOWN_METHOD", "Unknown method");
    }
  }

  async function handle(line: string): Promise<void> {
    let id: unknown = null;
    try {
      if (line.length > MAX_LINE) throw new BridgeError("INVALID_REQUEST", "Message too large");
      const message = object(JSON.parse(line), "message");
      id = message.id;
      if (typeof id === "string" && message.method === undefined) {
        const legacy = approvals.get(id);
        if (legacy) {
          const approved = (message.result as { decision?: unknown } | null)?.decision === "approved";
          legacy(approved ? "approved" : "denied");
        } else upstream.settle(id, message);
        return;
      }
      if (typeof id !== "number") throw new BridgeError("INVALID_REQUEST", "id must be a number");
      const result = await dispatch(text(message.method, "method"), object(message.params, "params"));
      send({ id, result });
    } catch (error) {
      const known = error instanceof BridgeError || error instanceof NeiaError
        || error instanceof SecurityBoundaryError;
      send({ id, error: {
        code: known ? error.code : error instanceof SyntaxError ? "INVALID_REQUEST" : "INTERNAL",
        // Unknown errors may echo page data, so their text is not forwarded.
        message: known ? (redactSensitive(error.message) as string).slice(0, 200) : "Request failed",
      } });
    }
  }

  const input = createInterface({ input: options.input, crlfDelay: Infinity });
  // Not awaited: replies must be read while an action is still running.
  input.on("line", (line) => void handle(line));

  let closing = false;
  async function shutdown(): Promise<void> {
    if (closing) return;
    closing = true;
    await stop().catch(() => {});
    options.onClose?.();
  }
  // Parent gone (stdin closed): never leave the browser behind.
  input.on("close", () => void shutdown());
  return { shutdown };
}
