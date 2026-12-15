/** Layer C contracts only. Planning is implemented in Python; nothing here calls a model. */
import type { NeiaSnapshotWire } from "../types.ts";

export interface PerceptionPort {
  inspect(targetId: string): Promise<{ wire: NeiaSnapshotWire }>;
}

export type ApprovalDecision = "approved" | "denied";

export interface ApprovalPort {
  request(summary: string): Promise<ApprovalDecision>;
}
