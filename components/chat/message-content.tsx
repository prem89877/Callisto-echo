import { parseMessageContent } from "@/lib/message-content";

function StreamingCaret() {
  return (
    <span
      aria-hidden
      className="ml-0.5 inline-block h-4 w-0.5 translate-y-0.5 animate-pulse bg-accent motion-reduce:animate-none"
    />
  );
}

interface MessageContentProps {
  content: string;
  /** Appends a caret to the last paragraph while a response is being generated. */
  streaming?: boolean;
}

export function MessageContent({ content, streaming = false }: MessageContentProps) {
  const blocks = parseMessageContent(content);

  if (blocks.length === 0) {
    return streaming ? <StreamingCaret /> : null;
  }

  return (
    <div className="space-y-4 text-[15px] leading-7">
      {blocks.map((block, index) => {
        switch (block.type) {
          case "paragraph":
            return (
              <p key={index} className="whitespace-pre-wrap [overflow-wrap:anywhere]">
                {block.text}
                {streaming && index === blocks.length - 1 && <StreamingCaret />}
              </p>
            );
        }
      })}
    </div>
  );
}
