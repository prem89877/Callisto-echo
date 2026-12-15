export * from "./types.ts";
export { NeiaError, redactUrl, type NeiaErrorCode } from "./errors.ts";
export { BrowserSession, type SessionOptions } from "./infra/session.ts";
export { ProfileManager, personalProfileDirs } from "./infra/profile.ts";
export { buildArgs, findChrome, type LaunchOptions } from "./infra/launcher.ts";
export type { ApprovalDecision, ApprovalPort, PerceptionPort } from "./agent/ports.ts";
export { ContextEngine, type ContextResult } from "./context/engine.ts";
export { applyDelta, diffContext } from "./context/diff.ts";
export { renderDebug, selectContext, type Selection } from "./context/select.ts";
export * from "./context/ir.ts";
export type { Reconciliation, ReferenceStatus } from "./context/reconcile.ts";
export type { VisualEvidence, VisualResult } from "./context/visual.ts";
export type { FrameIdentity, InjectionStatus, InspectionCapability } from "./frames/manager.ts";
export { ActionEngine, type ActionOptions } from "./actions/engine.ts";
export * from "./actions/types.ts";
export { identityConfidence, resolveQuery, describeElement } from "./actions/resolve.ts";
export { navigationProblem } from "./actions/policy.ts";

/** Prompt 4/5 security boundary contracts. */
export * from "./security.ts";
