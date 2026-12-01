/** Up/Down command recall for the input. Pure functions over a plain array (oldest first). */

export const MAX_HISTORY = 50;

/** A command currently shown in the input because of recall. */
export interface Recall {
  index: number;
  value: string;
}

export interface RecallResult {
  /** False means the key should behave normally (move the caret). */
  handled: boolean;
  recall: Recall | null;
  /** The text the input should now hold (only meaningful when handled). */
  value: string;
}

/** Adds a sent command. Blank text and an immediate repeat are skipped. */
export function pushCommand(history: readonly string[], text: string, max = MAX_HISTORY): string[] {
  const command = text.trim();
  if (command.length === 0 || history[history.length - 1] === command) return [...history];
  return [...history, command].slice(-max);
}

/** Up: the newest command when the input is empty, then older ones while the recalled text is untouched. */
export function recallPrevious(history: readonly string[], current: Recall | null, text: string): RecallResult {
  const unhandled: RecallResult = { handled: false, recall: current, value: text };
  if (history.length === 0) return unhandled;

  if (current === null) {
    if (text.trim().length > 0) return unhandled;
    const index = history.length - 1;
    return { handled: true, recall: { index, value: history[index] }, value: history[index] };
  }

  const index = Math.max(current.index - 1, 0);
  return { handled: true, recall: { index, value: history[index] }, value: history[index] };
}

/** Down: newer commands, then back to an empty input. Does nothing when not browsing. */
export function recallNext(history: readonly string[], current: Recall | null, text: string): RecallResult {
  if (current === null) return { handled: false, recall: null, value: text };
  if (current.index >= history.length - 1) return { handled: true, recall: null, value: "" };
  const index = current.index + 1;
  return { handled: true, recall: { index, value: history[index] }, value: history[index] };
}
