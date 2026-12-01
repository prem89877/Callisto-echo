"use client";

import { useEffect, useRef, useState, type FocusEvent, type FormEvent, type KeyboardEvent, type RefObject } from "react";
import { Lightbulb, Square, X } from "lucide-react";
import { AttachmentButton } from "@/components/chat/attachment-button";
import { AttachmentList } from "@/components/chat/attachment-list";
import { PromptTextarea } from "@/components/chat/prompt-textarea";
import { RecordingIndicator } from "@/components/chat/recording-indicator";
import { SendButton } from "@/components/chat/send-button";
import { SuggestionList } from "@/components/chat/suggestion-list";
import { StopGenerationButton } from "@/components/chat/stop-generation-button";
import { VoiceInputButton } from "@/components/chat/voice-input-button";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast-provider";
import { Tooltip } from "@/components/ui/tooltip";
import { FOCUS_INPUT_KEYS } from "@/config/shortcuts";
import { useIsApple } from "@/hooks/use-platform";
import { useOverlay } from "@/hooks/use-overlay";
import { recallNext, recallPrevious, type Recall } from "@/lib/command-history";
import { hasOpenOverlay } from "@/lib/overlay-stack";
import { ariaKeyShortcut, formatShortcut } from "@/lib/shortcuts";
import { cn } from "@/lib/utils";
import type { AttachedFile } from "@/types";

const PLACEHOLDER = "Task likhein: Hindi, Hinglish ya English";
const NOTICE_DURATION_MS = 4000;
const INVALID_DURATION_MS = 1200;

interface AssistantInputProps {
  /** Receives the trimmed message text. Return false to reject it; the typed text is then kept. */
  onSubmit: (text: string) => boolean | void;
  /** Turns the whole input off. */
  disabled?: boolean;
  /** A response is pending: typing is allowed, sending is not. */
  loading?: boolean;
  /** While loading, Send is replaced by a Stop button (also bound to Esc) that calls this. */
  onStop?: () => void;
  /** Suggested commands. They only fill the input; nothing is sent until the user submits. */
  suggestions?: readonly string[];
  /** When true (empty conversation) suggestions stay visible; otherwise only while the input is focused. */
  alwaysShowSuggestions?: boolean;
  /** The user closed the suggestions. A small button in the toolbar brings them back. */
  suggestionsHidden?: boolean;
  onSuggestionsHiddenChange?: (hidden: boolean) => void;
  /** Optional handle on the textarea, so the parent can return focus to it. */
  inputRef?: RefObject<HTMLTextAreaElement | null>;
  /** Commands sent earlier (oldest first). Up/Down in an empty input walks through them. */
  history?: readonly string[];
  /** A short status from the parent (for example "New conversation started."). The input's own notices win. */
  externalNotice?: string | null;
  className?: string;
}

export function AssistantInput({
  onSubmit,
  disabled = false,
  loading = false,
  onStop,
  suggestions = [],
  alwaysShowSuggestions = false,
  suggestionsHidden = false,
  onSuggestionsHiddenChange,
  inputRef,
  history = [],
  externalNotice = null,
  className,
}: AssistantInputProps) {
  const [value, setValue] = useState("");
  const [files, setFiles] = useState<AttachedFile[]>([]);
  const [recording, setRecording] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);
  const [invalidEmpty, setInvalidEmpty] = useState(false);
  const [focused, setFocused] = useState(false);

  const ownRef = useRef<HTMLTextAreaElement>(null);
  const textareaRef = inputRef ?? ownRef;
  const noticeTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const invalidTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const fileCounter = useRef(0);
  const wasRecording = useRef(false);
  /** The recalled command currently in the box, while the user has not edited it. */
  const recalled = useRef<Recall | null>(null);
  const isApple = useIsApple();
  const { info } = useToast();

  const text = value.trim();
  const canSubmit = text.length > 0 && !disabled && !loading;

  // Suggestions help when there is nothing typed yet. They never replace text the user is editing.
  const canSuggest = suggestions.length > 0 && !disabled && !recording && !!onSuggestionsHiddenChange;
  const showSuggestions =
    canSuggest && !suggestionsHidden && !loading && text.length === 0 && (alwaysShowSuggestions || focused);
  const showSuggestionsToggle = canSuggest && suggestionsHidden;

  // Escape closes the suggestions (as the topmost overlay, before anything else).
  useOverlay(showSuggestions, dismissSuggestions);

  useEffect(
    () => () => {
      clearTimeout(noticeTimer.current);
      clearTimeout(invalidTimer.current);
    },
    [],
  );

  // Simulated recording clock: purely local, no microphone involved.
  useEffect(() => {
    if (!recording) return;
    const timer = setInterval(() => setSeconds((current) => current + 1), 1000);
    return () => clearInterval(timer);
  }, [recording]);

  // Hand focus back to the textarea when the recording UI closes.
  useEffect(() => {
    if (wasRecording.current && !recording) textareaRef.current?.focus();
    wasRecording.current = recording;
  }, [recording, textareaRef]);

  function showNotice(message: string) {
    clearTimeout(noticeTimer.current);
    setNotice(message);
    noticeTimer.current = setTimeout(() => setNotice(null), NOTICE_DURATION_MS);
  }

  function flagEmptyValidation() {
    clearTimeout(invalidTimer.current);
    setInvalidEmpty(true);
    invalidTimer.current = setTimeout(() => setInvalidEmpty(false), INVALID_DURATION_MS);
    showNotice("Type a message before sending.");
    textareaRef.current?.focus();
  }

  function handleChange(nextValue: string) {
    if (invalidEmpty && nextValue.trim().length > 0) {
      clearTimeout(invalidTimer.current);
      setInvalidEmpty(false);
      setNotice(null);
    }
    setValue(nextValue);
  }

  function submit() {
    if (disabled) return;
    if (loading) {
      showNotice("Wait for the current response to finish, or press Esc to stop.");
      return;
    }
    if (!text) {
      flagEmptyValidation();
      return;
    }
    if (onSubmit(text) === false) return;
    recalled.current = null;
    setValue("");
    setInvalidEmpty(false);
    if (files.length > 0) {
      setFiles([]);
      info("Sent without attachments. File uploads aren't connected yet.", { dedupeKey: "attachments-unconnected" });
    } else {
      showNotice("Message sent.");
    }
    textareaRef.current?.focus();
  }

  function focusEnd() {
    const element = textareaRef.current;
    if (!element) return;
    element.focus();
    const end = element.value.length;
    element.setSelectionRange(end, end);
  }

  function pickSuggestion(suggestion: string) {
    setValue(suggestion);
    setInvalidEmpty(false);
    info("Suggestion added — press Enter to send", { dedupeKey: "suggestion-pick", durationMs: 2500 });
    // Wait for React to write the new value, then put the caret after it so the user can edit or press Enter.
    requestAnimationFrame(focusEnd);
  }

  /** Up/Down: walk through earlier commands. Returns true when the key was used. */
  function recallHistory(direction: "up" | "down"): boolean {
    const element = textareaRef.current;
    if (disabled || recording || !element) return false;

    // Recall only continues while the box still holds the untouched recalled text.
    const current = recalled.current && recalled.current.value === value ? recalled.current : null;

    // In multi-line text the arrows keep moving the caret between lines.
    if (current) {
      const caretOnFirstLine = !value.slice(0, element.selectionStart).includes("\n");
      const caretOnLastLine = !value.slice(element.selectionEnd).includes("\n");
      if (direction === "up" ? !caretOnFirstLine : !caretOnLastLine) return false;
    }

    const result = direction === "up" ? recallPrevious(history, current, value) : recallNext(history, current, value);
    if (!result.handled) return false;

    recalled.current = result.recall;
    setValue(result.value);
    requestAnimationFrame(focusEnd);
    return true;
  }

  function clearInput() {
    recalled.current = null;
    setValue("");
    setInvalidEmpty(false);
    textareaRef.current?.focus();
  }

  function dismissSuggestions() {
    onSuggestionsHiddenChange?.(true);
    // The list is about to unmount; keep keyboard focus in the form instead of dropping it.
    textareaRef.current?.focus();
  }

  function showSuggestionsAgain() {
    onSuggestionsHiddenChange?.(false);
    textareaRef.current?.focus();
  }

  function handleFormBlur(event: FocusEvent<HTMLFormElement>) {
    // Moving between controls inside the form is not leaving it.
    if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false);
  }

  function handleFormSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    submit();
  }

  function handleFormKeyDown(event: KeyboardEvent<HTMLFormElement>) {
    // An open panel or dialog gets the first Escape; stopping a reply comes after.
    if (event.key === "Escape" && loading && onStop && !recording && !hasOpenOverlay()) {
      event.preventDefault();
      onStop();
    }
  }

  function addFiles(fileNames: string[]) {
    const added = fileNames.map((name) => ({ id: `file-${++fileCounter.current}`, name }));
    setFiles((current) => [...current, ...added]);
  }

  function startRecording() {
    setSeconds(0);
    setRecording(true);
  }

  function stopRecording() {
    setRecording(false);
    info("Voice transcription isn't connected yet. Nothing was recorded.", { dedupeKey: "voice-unconnected" });
  }

  function handleRecordingKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Escape") setRecording(false);
  }

  return (
    <form
      aria-label="Message input"
      onSubmit={handleFormSubmit}
      onKeyDown={handleFormKeyDown}
      onFocus={() => setFocused(true)}
      onBlur={handleFormBlur}
      className={className}
    >
      {showSuggestions && (
        <SuggestionList
          suggestions={suggestions}
          onSelect={pickSuggestion}
          onDismiss={dismissSuggestions}
        />
      )}
      <div
        className={cn(
          "rounded-2xl border bg-surface shadow-sm transition-[border-color,box-shadow] duration-150",
          invalidEmpty
            ? "border-danger ring-2 ring-danger/20"
            : "border-border focus-within:border-accent focus-within:ring-2 focus-within:ring-accent/25",
          disabled && "opacity-60",
        )}
      >
        {recording ? (
          <div onKeyDown={handleRecordingKeyDown} className="flex items-center gap-3 p-3 sm:px-4">
            <div className="min-w-0 flex-1">
              <RecordingIndicator seconds={seconds} />
              <p className="mt-1 text-xs text-muted">Voice input preview · nothing is recorded or transcribed</p>
            </div>
            <Tooltip label="Cancel (Esc)">
              <Button variant="outline" size="icon-round" aria-label="Cancel recording" onClick={() => setRecording(false)}>
                <X className="size-4" aria-hidden />
              </Button>
            </Tooltip>
            <Tooltip label="Stop recording" align="end">
              <Button variant="primary" size="icon-round" aria-label="Stop recording" onClick={stopRecording} autoFocus>
                <Square className="size-3.5 fill-current" aria-hidden />
              </Button>
            </Tooltip>
          </div>
        ) : (
          <>
            {files.length > 0 && (
              <AttachmentList files={files} onRemove={(id) => setFiles((current) => current.filter((file) => file.id !== id))} />
            )}
            <PromptTextarea
              value={value}
              onChange={handleChange}
              onSubmit={submit}
              textareaRef={textareaRef}
              placeholder={PLACEHOLDER}
              disabled={disabled}
              invalid={invalidEmpty}
              onHistoryKey={recallHistory}
              shortcutHint={ariaKeyShortcut("focus-input", isApple)}
            />
            <div className="flex items-center justify-between px-2 pb-2 pt-1">
              <div className="flex items-center gap-1">
                <AttachmentButton onSelect={addFiles} disabled={disabled} />
                {showSuggestionsToggle && (
                  <Tooltip label="Show suggestions">
                    <Button variant="ghost" size="icon-round" aria-label="Show suggestions" onClick={showSuggestionsAgain}>
                      <Lightbulb className="size-4.5" aria-hidden />
                    </Button>
                  </Tooltip>
                )}
              </div>
              <div className="flex items-center gap-1">
                {text.length > 0 && !disabled && (
                  <Tooltip label="Clear message">
                    <Button variant="ghost" size="icon-round" aria-label="Clear message" onClick={clearInput} className="text-muted">
                      <X className="size-4" aria-hidden />
                    </Button>
                  </Tooltip>
                )}
                <VoiceInputButton onClick={startRecording} disabled={disabled} />
                {loading && onStop ? <StopGenerationButton onStop={onStop} /> : <SendButton disabled={!canSubmit} loading={loading} />}
              </div>
            </div>
          </>
        )}
      </div>

      <p role="status" className={cn("mt-2 min-h-4 text-center text-xs", invalidEmpty ? "text-danger" : "text-muted")}>
        {notice ?? externalNotice ?? (
          <span className="hidden sm:inline">
            Enter to send · Shift + Enter for a new line · {formatShortcut(FOCUS_INPUT_KEYS, isApple)} to focus
          </span>
        )}
      </p>
    </form>
  );
}
