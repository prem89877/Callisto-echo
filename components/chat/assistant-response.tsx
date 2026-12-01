import { memo } from "react";
import { GenerationError } from "@/components/chat/generation-error";
import { GenerationIndicator } from "@/components/chat/generation-indicator";
import { MessageActions } from "@/components/chat/message-actions";
import { ResponseContent } from "@/components/chat/response-content";
import { StreamingResponse } from "@/components/chat/streaming-response";
import { ThinkingIndicator } from "@/components/chat/thinking-indicator";
import { cn } from "@/lib/utils";
import type { ChatMessage } from "@/types";

interface AssistantResponseProps {
  message: ChatMessage;
  /** Called by the retry control of a failed response. */
  onRetry?: () => void;
  retryDisabled?: boolean;
  className?: string;
}

/** The body of an assistant message: whichever view matches its status. */
export const AssistantResponse = memo(function AssistantResponse({
  message,
  onRetry,
  retryDisabled,
  className,
}: AssistantResponseProps) {
  const status = message.status ?? "complete";
  const hasContent = message.content.trim().length > 0;

  return (
    <div className={cn("min-w-0", className)}>
      {status === "thinking" && <ThinkingIndicator />}

      {status === "generating" &&
        (hasContent ? (
          <StreamingResponse content={message.content} />
        ) : (
          <GenerationIndicator state="generating" announce={false} />
        ))}

      {status === "streaming" && <StreamingResponse content={message.content} />}

      {status === "error" && (
        <GenerationError message={message.error} onRetry={onRetry} retryDisabled={retryDisabled} />
      )}

      {status === "stopped" && (
        <>
          {hasContent && <ResponseContent content={message.content} />}
          <GenerationIndicator state="stopped" announce={false} className={hasContent ? "mt-3" : undefined} />
          {/* Copy keeps working on the partial text that was already displayed. */}
          {hasContent && <MessageActions text={message.content} className="mt-1" />}
        </>
      )}

      {status === "complete" && (
        <>
          <ResponseContent content={message.content} />
          {/* Copy puts the original Markdown source on the clipboard. */}
          <MessageActions text={message.content} className="mt-3" />
        </>
      )}
    </div>
  );
});
