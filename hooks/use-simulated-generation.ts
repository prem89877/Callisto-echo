"use client";

import { useCallback, useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { pickMockScript } from "@/config/demo-streaming";
import { isActiveStatus, isBusyState, stateFromMessages } from "@/lib/generation";
import type { ChatMessage, GenerationState } from "@/types";

const THINKING_MS = 900;
const GENERATING_MS = 600;
const TICK_MS = 24;
/** Upper bound for streaming a response, so very long mock text still finishes quickly. */
const MAX_STREAM_MS = 12000;
const MIN_CHARS_PER_TICK = 2;

type SetMessages = Dispatch<SetStateAction<readonly ChatMessage[]>>;

/**
 * Local simulation of a response: thinking → generating → streaming → completed (or error).
 * It updates ONE existing assistant message in place. Nothing leaves the browser.
 */
export function useSimulatedGeneration(setMessages: SetMessages, initialMessages: readonly ChatMessage[]) {
  const [phase, setPhase] = useState<GenerationState>(() => stateFromMessages(initialMessages));

  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  /** Bumped whenever a run ends or is cancelled, so late timer callbacks do nothing. */
  const runToken = useRef(0);
  const activeId = useRef<string | null>(null);
  const assistantCounter = useRef(0);
  const attempts = useRef(new Map<string, number>());

  const cancel = useCallback(() => {
    runToken.current += 1;
    clearTimeout(timer.current);
    activeId.current = null;
  }, []);

  useEffect(() => cancel, [cancel]);

  const patch = useCallback(
    (id: string, changes: Partial<ChatMessage>) => {
      setMessages((current) => current.map((message) => (message.id === id ? { ...message, ...changes } : message)));
    },
    [setMessages],
  );

  const run = useCallback(
    (id: string, prompt: string) => {
      cancel();
      const token = runToken.current;
      activeId.current = id;

      const attempt = attempts.current.get(id) ?? 0;
      attempts.current.set(id, attempt + 1);
      const script = pickMockScript(prompt, attempt);

      function later(delay: number, callback: () => void) {
        timer.current = setTimeout(() => {
          if (runToken.current === token) callback();
        }, delay);
      }

      function finish(state: GenerationState, changes: Partial<ChatMessage>) {
        patch(id, changes);
        setPhase(state);
        activeId.current = null;
      }

      setPhase("thinking");

      later(THINKING_MS, () => {
        patch(id, { status: "generating" });
        setPhase("generating");

        later(GENERATING_MS, () => {
          if (script.kind === "error") {
            finish("error", { status: "error", error: script.error });
            return;
          }

          patch(id, { status: "streaming" });
          setPhase("streaming");

          const { text } = script;
          const perTick = Math.max(MIN_CHARS_PER_TICK, Math.ceil(text.length / (MAX_STREAM_MS / TICK_MS)));
          let shown = 0;

          const tick = () => {
            shown = Math.min(text.length, shown + perTick);
            // Never cut between the two halves of a surrogate pair (emoji and similar).
            const last = text.charCodeAt(shown - 1);
            if (shown < text.length && last >= 0xd800 && last <= 0xdbff) shown += 1;

            if (shown >= text.length) {
              finish("completed", { content: text, status: "complete" });
            } else {
              patch(id, { content: text.slice(0, shown) });
              later(TICK_MS, tick);
            }
          };

          later(TICK_MS, tick);
        });
      });
    },
    [cancel, patch],
  );

  /** True while a simulated run is in progress. Reads a ref, so it is accurate even before React re-renders. */
  const isRunning = useCallback(() => activeId.current !== null, []);

  /** Appends one assistant message in the thinking state and starts a simulated response. */
  const start = useCallback(
    (prompt: string): boolean => {
      if (activeId.current) return false;

      assistantCounter.current += 1;
      const id = `local-assistant-${assistantCounter.current}`;
      setMessages((current) => [
        ...current,
        { id, role: "assistant", content: "", createdAt: new Date().toISOString(), status: "thinking" },
      ]);
      run(id, prompt);
      return true;
    },
    [run, setMessages],
  );

  /** Re-runs the same assistant message (no duplicate message is created). */
  const retry = useCallback(
    (messageId: string, prompt: string): boolean => {
      if (activeId.current) return false;

      patch(messageId, { content: "", status: "thinking", error: undefined, createdAt: new Date().toISOString() });
      run(messageId, prompt);
      return true;
    },
    [patch, run],
  );

  /** Stops text immediately and keeps whatever has already been displayed. Returns true if an active run stopped. */
  const stop = useCallback((): boolean => {
    const wasRunning = activeId.current !== null;
    cancel();

    setMessages((current) =>
      current.map((message) =>
        message.role === "assistant" && isActiveStatus(message.status) ? { ...message, status: "stopped" } : message,
      ),
    );
    setPhase((current) => (isBusyState(current) ? "stopped" : current));
    return wasRunning;
  }, [cancel, setMessages]);

  /** Cancels any running simulation and syncs the state to a new set of messages. */
  const reset = useCallback(
    (messages: readonly ChatMessage[]) => {
      cancel();
      if (messages.length === 0) attempts.current.clear();
      setPhase(stateFromMessages(messages));
    },
    [cancel],
  );

  return { phase, start, retry, stop, reset, isRunning };
}
