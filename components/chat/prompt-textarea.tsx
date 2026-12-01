"use client";

import { useCallback, useEffect, useLayoutEffect, type KeyboardEvent, type RefObject } from "react";

const MAX_HEIGHT_PX = 200;
const MIN_MAX_HEIGHT_PX = 96;

/** Up to 200px, but never more than 40% of the visible height (a phone with the keyboard open is short). */
function maxHeightPx(): number {
  const visible = window.visualViewport?.height ?? window.innerHeight;
  return Math.max(MIN_MAX_HEIGHT_PX, Math.min(MAX_HEIGHT_PX, Math.floor(visible * 0.4)));
}

interface PromptTextareaProps {
  value: string;
  onChange: (value: string) => void;
  /** Called when the user presses Enter (without Shift). */
  onSubmit: () => void;
  textareaRef: RefObject<HTMLTextAreaElement | null>;
  placeholder: string;
  disabled?: boolean;
  invalid?: boolean;
  /** Up/Down pressed. Return true when the key was used to recall a command, so the caret does not move. */
  onHistoryKey?: (direction: "up" | "down") => boolean;
  /** Value for aria-keyshortcuts, announcing the focus shortcut to assistive technology. */
  shortcutHint?: string;
}

export function PromptTextarea({
  value,
  onChange,
  onSubmit,
  textareaRef,
  placeholder,
  disabled,
  invalid = false,
  onHistoryKey,
  shortcutHint,
}: PromptTextareaProps) {
  // Grow with the content up to MAX_HEIGHT_PX, then scroll inside the textarea.
  const fit = useCallback(() => {
    const element = textareaRef.current;
    if (!element) return;
    const limit = maxHeightPx();
    element.style.height = "auto";
    element.style.height = `${Math.min(element.scrollHeight, limit)}px`;
    element.style.overflowY = element.scrollHeight > limit ? "auto" : "hidden";
  }, [textareaRef]);

  useLayoutEffect(fit, [fit, value]);

  useEffect(() => {
    // The visual viewport also shrinks when the phone keyboard opens.
    const viewport = window.visualViewport;
    window.addEventListener("resize", fit);
    viewport?.addEventListener("resize", fit);
    return () => {
      window.removeEventListener("resize", fit);
      viewport?.removeEventListener("resize", fit);
    };
  }, [fit]);

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    const composing = event.nativeEvent.isComposing || event.keyCode === 229;

    // Up/Down recall earlier commands. Modified arrows (selection, word jumps) keep their normal meaning.
    if ((event.key === "ArrowUp" || event.key === "ArrowDown") && !composing) {
      if (event.shiftKey || event.altKey || event.ctrlKey || event.metaKey) return;
      if (onHistoryKey?.(event.key === "ArrowUp" ? "up" : "down")) event.preventDefault();
      return;
    }

    // Shift+Enter inserts a new line; Enter during IME composition confirms the text instead.
    // keyCode 229 is how Safari reports the Enter that confirms Hindi/IME text.
    if (event.key !== "Enter" || event.shiftKey || event.nativeEvent.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    onSubmit();
  }

  return (
    <textarea
      ref={textareaRef}
      name="message"
      rows={1}
      value={value}
      disabled={disabled}
      placeholder={placeholder}
      aria-label="Message CALLISTO ECHO"
      aria-invalid={invalid || undefined}
      aria-keyshortcuts={shortcutHint}
      data-assistant-input=""
      enterKeyHint="send"
      spellCheck={false}
      autoCorrect="off"
      autoCapitalize="sentences"
      dir="auto"
      onChange={(event) => onChange(event.target.value)}
      onKeyDown={handleKeyDown}
      className="block w-full resize-none bg-transparent px-4 pb-1 pt-3.5 text-[15px] leading-6 coarse:text-base [overflow-wrap:anywhere] placeholder:text-muted placeholder:text-ellipsis focus:outline-none disabled:cursor-not-allowed"
    />
  );
}
