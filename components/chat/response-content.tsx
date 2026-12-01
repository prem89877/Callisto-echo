import { MarkdownRenderer } from "@/components/chat/markdown-renderer";

function StreamingCaret() {
  return (
    <span
      aria-hidden
      className="ml-0.5 inline-block h-4 w-0.5 translate-y-0.5 animate-pulse bg-accent motion-reduce:animate-none"
    />
  );
}

interface ResponseContentProps {
  content: string;
  /** Appends a caret after the text while a response is being generated. */
  streaming?: boolean;
}

/** Base typography and wrapping rules for response text. */
export function ResponseContent({ content, streaming = false }: ResponseContentProps) {
  const hasContent = content.trim().length > 0;

  if (!hasContent) {
    return streaming ? <StreamingCaret /> : null;
  }

  return (
    <div className="min-w-0 text-[15px] leading-7 [overflow-wrap:anywhere]">
      <MarkdownRenderer content={content} trailing={streaming ? <StreamingCaret /> : undefined} />
    </div>
  );
}
