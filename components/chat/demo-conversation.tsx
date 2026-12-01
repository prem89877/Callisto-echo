"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AssistantInput } from "@/components/chat/assistant-input";
import { ConversationContainer } from "@/components/chat/conversation-container";
import { EmptyConversation } from "@/components/chat/empty-conversation";
import { GenerationIndicator } from "@/components/chat/generation-indicator";
import { QuickActions } from "@/components/chat/quick-actions";
import { Container } from "@/components/layout/container";
import { SegmentedControl, type SegmentedOption } from "@/components/ui/segmented-control";
import { useToast } from "@/components/ui/toast-provider";
import { useRegisterWorkspaceHandlers } from "@/components/workspace/workspace-actions-context";
import { demoScenarios, type DemoScenario } from "@/config/demo-conversation";
import { useSimulatedGeneration } from "@/hooks/use-simulated-generation";
import { pushCommand } from "@/lib/command-history";
import { isBusyState } from "@/lib/generation";
import { getSuggestions } from "@/lib/suggestions";
import type { ChatMessage } from "@/types";

const EMPTY_SUGGESTIONS: readonly string[] = [];

const scenarioOptions: readonly SegmentedOption<DemoScenario>[] = [
  { value: "conversation", label: "Conversation" },
  { value: "markdown", label: "Markdown" },
  { value: "thinking", label: "Thinking" },
  { value: "generating", label: "Generating" },
  { value: "streaming", label: "Streaming" },
  { value: "stopped", label: "Stopped" },
  { value: "error", label: "Error" },
  { value: "long", label: "Long text" },
  { value: "empty", label: "Empty" },
  { value: "disabled", label: "Input off" },
];

/**
 * Local-only conversation: demo scenarios for previewing UI states, plus messages the
 * user types. Nothing is sent anywhere; assistant replies are simulated in the browser.
 */
export function DemoConversation() {
  const [scenario, setScenario] = useState<DemoScenario>("conversation");
  const [messages, setMessages] = useState<readonly ChatMessage[]>(demoScenarios.conversation);
  const [suggestionsHidden, setSuggestionsHidden] = useState(false);
  const [history, setHistory] = useState<readonly string[]>([]);
  const messageCounter = useRef(0);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const messagesRef = useRef(messages);
  const { phase, start, retry, stop, reset, isRunning } = useSimulatedGeneration(setMessages, demoScenarios.conversation);
  const { info } = useToast();

  useEffect(() => {
    messagesRef.current = messages;
  }, [messages]);

  const busy = isBusyState(phase);
  const inputOff = scenario === "disabled";

  // Deterministic, frontend-only hints chosen from the conversation so far. Skipped while streaming to avoid tick recalculations.
  const suggestions = useMemo(() => {
    if (busy) return EMPTY_SUGGESTIONS;
    return getSuggestions(messages).map((suggestion) => suggestion.text);
  }, [busy, messages]);

  /** Waits a frame so a just-enabled input (for example after leaving "Input off") can take focus. */
  const focusInputSoon = useCallback(() => {
    requestAnimationFrame(() => inputRef.current?.focus());
  }, []);

  /** Ctrl/Cmd+Shift+O and the sidebar's New task. Stops any reply, empties the chat, keeps the typed draft. */
  const startNewConversation = useCallback(() => {
    reset([]);
    setScenario("empty");
    setMessages([]);
    setSuggestionsHidden(false);
    info("New conversation started", { dedupeKey: "new-conversation" });
    focusInputSoon();
  }, [focusInputSoon, info, reset]);

  useRegisterWorkspaceHandlers({
    focusInput: () => inputRef.current?.focus(),
    newConversation: startNewConversation,
  });

  const handleScenarioChange = useCallback(
    (next: DemoScenario) => {
      reset(demoScenarios[next]);
      setScenario(next);
      setSuggestionsHidden(false);
      setMessages(demoScenarios[next]);
    },
    [reset],
  );

  /** Returns false when the message was not accepted, so the input keeps the typed text. */
  const handleSubmit = useCallback(
    (text: string): boolean => {
      // A fast double Enter can arrive before React re-renders with busy = true.
      if (isRunning()) return false;

      const message: ChatMessage = {
        id: `local-${++messageCounter.current}`,
        role: "user",
        content: text,
        createdAt: new Date().toISOString(),
      };
      setMessages((current) => [...current, message]);
      setHistory((current) => pushCommand(current, text));
      start(text);
      return true;
    },
    [isRunning, start],
  );

  const handleRetry = useCallback(
    (messageId: string) => {
      const currentMessages = messagesRef.current;
      const index = currentMessages.findIndex((message) => message.id === messageId);
      const prompt = currentMessages
        .slice(0, Math.max(index, 0))
        .reverse()
        .find((message) => message.role === "user")?.content;
      if (prompt) retry(messageId, prompt);
    },
    [retry],
  );

  const handleStop = useCallback(() => {
    if (stop()) {
      info("Response stopped", { dedupeKey: "generation-stop" });
    }
  }, [info, stop]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="hide-on-short-keyboard shrink-0 border-b border-border">
        <Container size="md" className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-2">
          <p className="text-xs text-muted">Demo preview · simulated replies. Try “long”, “code” or “error”.</p>
          <div className="max-w-full overflow-x-auto [scrollbar-width:none]">
            <SegmentedControl
              options={scenarioOptions}
              value={scenario}
              onChange={handleScenarioChange}
              ariaLabel="Demo state"
            />
          </div>
        </Container>
      </div>

      {messages.length === 0 ? (
        <EmptyConversation>
          <QuickActions
            variant="full"
            onAction={handleSubmit}
            busy={busy}
            disabled={inputOff}
            onKeyboardAction={() => inputRef.current?.focus()}
          />
        </EmptyConversation>
      ) : (
        <ConversationContainer key={scenario} messages={messages} onRetry={handleRetry} retryDisabled={busy} />
      )}

      <div className="composer-pad shrink-0 pt-2">
        <Container size="md">
          <GenerationIndicator state={phase} className="mb-2 text-xs" />
          {messages.length > 0 && !inputOff && (
            <QuickActions
              variant="compact"
              onAction={handleSubmit}
              busy={busy}
              onKeyboardAction={() => inputRef.current?.focus()}
              className="hide-on-short-keyboard mb-1"
            />
          )}
          <AssistantInput
            onSubmit={handleSubmit}
            onStop={handleStop}
            disabled={inputOff}
            loading={busy}
            suggestions={suggestions}
            alwaysShowSuggestions={messages.length === 0}
            suggestionsHidden={suggestionsHidden}
            onSuggestionsHiddenChange={setSuggestionsHidden}
            inputRef={inputRef}
            history={history}
          />
        </Container>
      </div>
    </div>
  );
}
