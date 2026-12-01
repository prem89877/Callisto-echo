/** Keyboard shortcut helpers. Pure functions, so they can be tested without a browser. */

export type ShortcutAction = "focus-input" | "new-conversation";

export interface KeyEventLike {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
}

/**
 * Maps a key press to an app shortcut, or null.
 * The modifier is Cmd on Apple platforms and Ctrl elsewhere; the other one must NOT be held,
 * so Ctrl+K on a Mac (an Emacs-style "kill line" in text fields) is left alone.
 */
export function matchShortcut(event: KeyEventLike, isApple: boolean): ShortcutAction | null {
  const mod = isApple ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey;
  if (!mod || event.altKey) return null;

  const key = event.key.toLowerCase();
  if (key === "k" && !event.shiftKey) return "focus-input";
  if (key === "o" && event.shiftKey) return "new-conversation";
  return null;
}

/** The little the guards need to know about an event target (an Element satisfies this). */
export interface TargetLike {
  tagName?: string;
  type?: string;
  isContentEditable?: boolean;
  hasAttribute?: (name: string) => boolean;
}

const NON_TEXT_INPUT_TYPES = ["button", "checkbox", "radio", "range", "file", "submit", "reset", "color", "image"];

/** True for text fields, selects and contenteditable areas, where typing should not trigger shortcuts. */
export function isEditableTarget(target: unknown): boolean {
  if (!target || typeof target !== "object") return false;
  const element = target as TargetLike;
  if (element.isContentEditable) return true;
  const tag = element.tagName?.toUpperCase();
  if (tag === "TEXTAREA" || tag === "SELECT") return true;
  if (tag === "INPUT") return !NON_TEXT_INPUT_TYPES.includes((element.type ?? "text").toLowerCase());
  return false;
}

/** The assistant's own command box is marked with data-assistant-input. */
export function isAssistantInput(target: unknown): boolean {
  if (!target || typeof target !== "object") return false;
  return (target as TargetLike).hasAttribute?.("data-assistant-input") === true;
}

/** Shortcuts work everywhere except inside other text fields. The command box is explicitly allowed. */
export function shouldHandleShortcut(target: unknown): boolean {
  return !isEditableTarget(target) || isAssistantInput(target);
}

export type ShortcutKey = "mod" | "shift" | "enter" | "esc" | "up" | "down" | (string & Record<never, never>);

export interface KeyLabel {
  /** What is drawn on the key. */
  text: string;
  /** What a screen reader should say. */
  spoken: string;
}

export function keyLabel(key: ShortcutKey, isApple: boolean): KeyLabel {
  switch (key) {
    case "mod":
      return isApple ? { text: "Cmd", spoken: "Command" } : { text: "Ctrl", spoken: "Control" };
    case "shift":
      return { text: "Shift", spoken: "Shift" };
    case "enter":
      return { text: "Enter", spoken: "Enter" };
    case "esc":
      return { text: "Esc", spoken: "Escape" };
    case "up":
      return { text: "↑", spoken: "Up arrow" };
    case "down":
      return { text: "↓", spoken: "Down arrow" };
    default:
      return { text: key.toUpperCase(), spoken: key.toUpperCase() };
  }
}

/** Plain-text form, e.g. "Ctrl+Shift+O" or "Cmd+K". */
export function formatShortcut(keys: readonly ShortcutKey[], isApple: boolean): string {
  return keys.map((key) => keyLabel(key, isApple).text).join("+");
}

/** Screen-reader form, e.g. "Control plus Shift plus O". */
export function spokenShortcut(keys: readonly ShortcutKey[], isApple: boolean): string {
  return keys.map((key) => keyLabel(key, isApple).spoken).join(" plus ");
}

/** Value for aria-keyshortcuts, e.g. "Control+K" or "Meta+K". */
export function ariaKeyShortcut(action: ShortcutAction, isApple: boolean): string {
  const mod = isApple ? "Meta" : "Control";
  return action === "focus-input" ? `${mod}+K` : `${mod}+Shift+O`;
}
