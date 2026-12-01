import { MessageTimestamp } from "@/components/chat/message-timestamp";
import type { ChatMessage } from "@/types";

export function UserMessage({ message }: { message: ChatMessage }) {
  return (
    <article className="flex flex-col items-end gap-1.5">
      <span className="sr-only">You said:</span>
      <div className="max-w-[85%] whitespace-pre-wrap rounded-2xl rounded-br-md border border-border bg-surface px-4 py-2.5 text-[15px] leading-6 [overflow-wrap:anywhere] sm:max-w-[75%]">
        {message.content}
      </div>
      <MessageTimestamp iso={message.createdAt} />
    </article>
  );
}
