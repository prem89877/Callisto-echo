"use client";

import { memo, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowDown } from "lucide-react";
import { AssistantMessage } from "@/components/chat/assistant-message";
import { UserMessage } from "@/components/chat/user-message";
import { Container } from "@/components/layout/container";
import { Button } from "@/components/ui/button";
import type { ChatMessage } from "@/types";

/** Within this distance of the bottom, the view keeps following new text. */
const NEAR_BOTTOM_PX = 80;

interface MessageRowProps {
  message: ChatMessage;
  onRetry?: (messageId: string) => void;
  retryDisabled?: boolean;
}

const MessageRow = memo(function MessageRow({ message, onRetry, retryDisabled }: MessageRowProps) {
  const handleRetry = useCallback(() => {
    onRetry?.(message.id);
  }, [onRetry, message.id]);

  return (
    <li>
      {message.role === "user" ? (
        <UserMessage message={message} />
      ) : (
        <AssistantMessage
          message={message}
          onRetry={onRetry ? handleRetry : undefined}
          retryDisabled={retryDisabled}
        />
      )}
    </li>
  );
});

interface ConversationContainerProps {
  messages: readonly ChatMessage[];
  onRetry?: (messageId: string) => void;
  retryDisabled?: boolean;
}

export function ConversationContainer({ messages, onRetry, retryDisabled }: ConversationContainerProps) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const contentRef = useRef<HTMLOListElement>(null);
  /** True while the reader is at (or near) the bottom, so the view should follow new text. */
  const followRef = useRef(true);
  const lastUserIdRef = useRef<string | null>(null);
  /** Where our own scrolling last landed, so its scroll event is not mistaken for the reader scrolling. */
  const pinnedTopRef = useRef<number | null>(null);
  const [showJump, setShowJump] = useState(false);

  const pinToBottom = useCallback(() => {
    const element = scrollRef.current;
    if (!element) return;
    const targetTop = element.scrollHeight - element.clientHeight;
    if (Math.abs(element.scrollTop - targetTop) < 1) return;
    element.scrollTop = element.scrollHeight;
    pinnedTopRef.current = element.scrollTop;
  }, []);

  function handleScroll() {
    const element = scrollRef.current;
    if (!element) return;
    if (pinnedTopRef.current !== null && Math.abs(element.scrollTop - pinnedTopRef.current) < 1) {
      pinnedTopRef.current = null;
      setShowJump(false);
      return;
    }
    const near = element.scrollHeight - element.scrollTop - element.clientHeight <= NEAR_BOTTOM_PX;
    followRef.current = near;
    setShowJump(!near);
  }

  function jumpToLatest() {
    followRef.current = true;
    pinToBottom();
    setShowJump(false);
  }

  // A newly sent message always brings the view to the bottom; other updates only follow a reader who is already there.
  useLayoutEffect(() => {
    // The assistant placeholder is added together with the user's message, so look for the newest user message.
    let lastUserId: string | null = null;
    for (let index = messages.length - 1; index >= 0; index -= 1) {
      if (messages[index].role === "user") {
        lastUserId = messages[index].id;
        break;
      }
    }
    if (lastUserId && lastUserId !== lastUserIdRef.current) {
      lastUserIdRef.current = lastUserId;
      followRef.current = true;
    }
    if (followRef.current) pinToBottom();
  }, [messages, pinToBottom]);

  // Text reflows (Markdown, tables, code blocks) change the height without changing the messages.
  // Coalesce resize callbacks to one animation frame to avoid layout thrashing during streaming.
  useEffect(() => {
    const content = contentRef.current;
    if (!content || typeof ResizeObserver === "undefined") return;

    let frameId: number | null = null;
    const observer = new ResizeObserver(() => {
      if (!followRef.current || frameId !== null) return;
      frameId = requestAnimationFrame(() => {
        frameId = null;
        if (followRef.current) pinToBottom();
      });
    });

    observer.observe(content);
    // The scroller itself resizes when the phone keyboard opens or the screen rotates.
    if (scrollRef.current) observer.observe(scrollRef.current);

    return () => {
      if (frameId !== null) cancelAnimationFrame(frameId);
      observer.disconnect();
    };
  }, [pinToBottom]);

  return (
    <div className="relative flex min-h-0 flex-1 flex-col">
      <div
        ref={scrollRef}
        onScroll={handleScroll}
        role="log"
        aria-label="Conversation"
        // Streaming text must not be read out chunk by chunk; the status indicator announces progress.
        aria-live="off"
        tabIndex={0}
        className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden overscroll-y-contain focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-accent"
      >
        <Container size="md" className="py-5 sm:py-8">
          <ol ref={contentRef} className="space-y-6 sm:space-y-8">
            {messages.map((message) => (
              <MessageRow
                key={message.id}
                message={message}
                onRetry={message.status === "error" ? onRetry : undefined}
                retryDisabled={retryDisabled}
              />
            ))}
          </ol>
        </Container>
      </div>

      {showJump && (
        <div className="pointer-events-none absolute inset-x-0 bottom-3 flex justify-center animate-toast-in motion-reduce:animate-none">
          <Button variant="outline" size="sm" onClick={jumpToLatest} className="pointer-events-auto bg-background shadow-md">
            <ArrowDown className="size-3.5" aria-hidden />
            Jump to latest
          </Button>
        </div>
      )}
    </div>
  );
}
