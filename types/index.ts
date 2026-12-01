export interface SiteConfig {
  name: string;
  tagline: string;
  description: string;
}

export interface Task {
  id: string;
  title: string;
}

export interface UserProfile {
  name: string;
  detail: string;
}

export type MessageRole = "user" | "assistant";

export type MessageStatus = "thinking" | "generating" | "streaming" | "complete" | "stopped" | "error";

/** Conversation-level generation state, shown by the status indicator. */
export type GenerationState = "idle" | "thinking" | "generating" | "streaming" | "completed" | "error" | "stopped";

export interface ChatMessage {
  id: string;
  role: MessageRole;
  content: string;
  /** ISO 8601 timestamp. */
  createdAt: string;
  /** Assistant messages only; defaults to "complete". "complete" is the Completed state. */
  status?: MessageStatus;
  /** Shown when status is "error". */
  error?: string;
}

/** A file the user picked in the attachment UI. Only the name is kept; nothing is uploaded or read. */
export interface AttachedFile {
  id: string;
  name: string;
}
