import { AssistantResponse } from "@/components/chat/assistant-response";
import { BrandMark } from "@/components/layout/brand";
import { MessageTimestamp } from "@/components/chat/message-timestamp";
import { siteConfig } from "@/config/site";
import { isActiveStatus } from "@/lib/generation";
import type { ChatMessage } from "@/types";

interface AssistantMessageProps {
  message: ChatMessage;
  onRetry?: () => void;
  retryDisabled?: boolean;
}

export function AssistantMessage({ message, onRetry, retryDisabled }: AssistantMessageProps) {
  return (
    <article aria-busy={isActiveStatus(message.status)} className="flex gap-3 sm:gap-4">
      <BrandMark className="mt-0.5 size-8 rounded-full" />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline gap-2">
          <span className="text-sm font-semibold">{siteConfig.name}</span>
          <MessageTimestamp iso={message.createdAt} />
        </div>

        <AssistantResponse message={message} onRetry={onRetry} retryDisabled={retryDisabled} className="mt-2" />
      </div>
    </article>
  );
}
