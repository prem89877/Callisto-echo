/** Real bridge server with a fake browser session, driven by the Python tests. No Chromium. */
import { serve } from "../../src/bridge/serve.ts";
import { toWire, buildSnapshot } from "../../src/perception/context.ts";
import { emptyInspection } from "../../src/perception/inspect.ts";
import { obtainAASFApproval } from "../../src/security.ts";

function wire() {
  const inspection = emptyInspection();
  inspection.title = "Peer";
  inspection.frames.push({
    frameId: "M", url: "", accessibility: "ok", hook: { status: "installed", captured: 0, failures: 0 },
  });
  inspection.origins.set("M", "https://shop.test").set("F", "null");
  inspection.segments.push(
    { frameId: "M", kind: "visible_text", text: "line one\nline two" },
    { frameId: "F", kind: "dom_attribute", text: "opaque label" },
  );
  return toWire(buildSnapshot("peer-1", "https://shop.test/", inspection), inspection.segments);
}

serve({
  input: process.stdin,
  output: process.stdout,
  env: process.env,
  onClose: () => process.exit(0),
  createSession: (options) => {
    const { capabilities, aasf, audit } = options.actions!;
    const attempt = async (work: () => Promise<unknown>) => {
      try {
        return { ok: true, value: await work() };
      } catch (error) {
        return { ok: false, code: (error as { code?: string }).code };
      }
    };
    const session = {
      state: "idle",
      start: async () => { session.state = "running"; },
      stop: async () => { session.state = "stopped"; },
      context: { capture: async () => ({ wire: wire(), ambiguous: false }) },
      actions: {
        execute: async () => {
          const request = {
            requestId: "r1", action: "click", origin: "https://shop.test", risk: "high" as const,
            targetFingerprint: "f".repeat(64), summary: "Pay",
          };
          await audit!.write({ id: "e1", at: "now", category: "session", outcome: "allowed",
            reasonCode: "PEER", correlationId: "r1" });
          return {
            capability: await attempt(() => capabilities!.resolve("https://shop.test", "click")),
            approval: await attempt(async () => (await obtainAASFApproval(aasf!, request)).decision),
          };
        },
      },
    };
    return session as never;
  },
});
