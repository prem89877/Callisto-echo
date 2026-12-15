import type { CdpConnection, CdpPayload } from "../cdp/connection.ts";
import type { HookReport } from "../types.ts";
import { HOOK_MARKER } from "./bootstrap.ts";

export interface HookHandle {
  report: HookReport;
  /** objectId of the private vault in this frame's main world. */
  vaultId?: string;
}

const unavailable = (): HookHandle => ({ report: { status: "unavailable", captured: 0, failures: 0 } });

async function properties(cdp: CdpConnection, sessionId: string, objectId: string) {
  return cdp.send("Runtime.getProperties", { objectId, ownProperties: true }, sessionId);
}

/** Reads hook state for the frame that owns `documentObjectId`. */
export async function readHook(
  cdp: CdpConnection,
  sessionId: string,
  documentObjectId: string,
): Promise<HookHandle> {
  try {
    const { result: fn } = await cdp.send(
      "Runtime.callFunctionOn",
      {
        objectId: documentObjectId,
        functionDeclaration: `function () {
          const fn = this.defaultView.Element.prototype.attachShadow;
          return fn && fn[Symbol.for("${HOOK_MARKER}")] ? fn : null;
        }`,
      },
      sessionId,
    );
    if (!fn.objectId) return { report: { status: "tampered", captured: 0, failures: 0 } };
    const { internalProperties = [] } = await properties(cdp, sessionId, fn.objectId);
    const scopes = internalProperties.find((p: CdpPayload) => p.name === "[[Scopes]]");
    if (!scopes) return unavailable();
    for (const scope of (await properties(cdp, sessionId, scopes.value.objectId)).result) {
      if (!scope.value?.objectId) continue;
      const vars = (await properties(cdp, sessionId, scope.value.objectId)).result;
      const vault = vars.find((p: CdpPayload) => p.name === "vault");
      if (!vault) continue;
      const fields = (await properties(cdp, sessionId, vault.value.objectId)).result;
      const read = (name: string) => fields.find((p: CdpPayload) => p.name === name)?.value?.value;
      return {
        vaultId: vault.value.objectId,
        report: {
          status: read("late") ? "late" : "installed",
          captured: Number(read("captured") ?? 0),
          failures: Number(read("failures") ?? 0),
        },
      };
    }
    return unavailable();
  } catch {
    return unavailable();
  }
}

/** The captured ShadowRoot for a host, or undefined. */
export async function capturedRoot(
  cdp: CdpConnection,
  sessionId: string,
  vaultId: string,
  hostObjectId: string,
): Promise<string | undefined> {
  try {
    const { result } = await cdp.send(
      "Runtime.callFunctionOn",
      {
        objectId: vaultId,
        functionDeclaration: "function (host) { return this.get(host); }",
        arguments: [{ objectId: hostObjectId }],
      },
      sessionId,
    );
    return result.objectId;
  } catch {
    return undefined; // e.g. cross-realm host
  }
}
