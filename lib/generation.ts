import type { ChatMessage, GenerationState, MessageStatus } from "@/types";

const ACTIVE_STATUSES: readonly (MessageStatus | undefined)[] = ["thinking", "generating", "streaming"];
const BUSY_STATES: readonly GenerationState[] = ["thinking", "generating", "streaming"];

export const GENERATION_STATUS_LABELS: Record<GenerationState, string> = {
  idle: "Ready",
  thinking: "Thinking…",
  generating: "Preparing response…",
  streaming: "Writing response…",
  completed: "Response complete",
  error: "Response failed",
  stopped: "Response stopped",
};

/** True while a response is still being prepared or written. */
export function isActiveStatus(status: MessageStatus | undefined): boolean {
  return ACTIVE_STATUSES.includes(status);
}

/** True while the assistant is working; sending is blocked and Stop is available. */
export function isBusyState(state: GenerationState): boolean {
  return BUSY_STATES.includes(state);
}

/** The state implied by a message list that was not produced by a live run (e.g. a demo scenario). */
export function stateFromMessages(messages: readonly ChatMessage[]): GenerationState {
  const last = messages[messages.length - 1];
  if (last?.role !== "assistant") return "idle";

  switch (last.status) {
    case "thinking":
    case "generating":
    case "streaming":
    case "error":
    case "stopped":
      return last.status;
    default:
      return "idle";
  }
}
