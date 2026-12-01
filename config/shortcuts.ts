import type { ShortcutKey } from "../lib/shortcuts.ts";

export interface ShortcutDefinition {
  id: string;
  label: string;
  keys: readonly ShortcutKey[];
}

export interface ShortcutGroup {
  title: string;
  shortcuts: readonly ShortcutDefinition[];
}

/** Single source for the help dialog and the on-screen hints. */
export const FOCUS_INPUT_KEYS: readonly ShortcutKey[] = ["mod", "k"];
export const NEW_CONVERSATION_KEYS: readonly ShortcutKey[] = ["mod", "shift", "o"];

export const shortcutGroups: readonly ShortcutGroup[] = [
  {
    title: "Anywhere",
    shortcuts: [
      { id: "focus-input", label: "Focus the command input", keys: FOCUS_INPUT_KEYS },
      { id: "new-conversation", label: "Start a new conversation", keys: NEW_CONVERSATION_KEYS },
      { id: "close", label: "Close dialog, menu or suggestions", keys: ["esc"] },
    ],
  },
  {
    title: "In the command input",
    shortcuts: [
      { id: "send", label: "Send the command", keys: ["enter"] },
      { id: "newline", label: "New line", keys: ["shift", "enter"] },
      { id: "previous", label: "Previous command (when empty)", keys: ["up"] },
      { id: "next", label: "Next command (while browsing)", keys: ["down"] },
      { id: "stop", label: "Stop a reply in progress", keys: ["esc"] },
    ],
  },
];
