import { ResponseContent } from "@/components/chat/response-content";

/** A response that is still being written: the text so far plus a caret at the end. */
export function StreamingResponse({ content }: { content: string }) {
  return (
    <div aria-busy="true">
      <ResponseContent content={content} streaming />
    </div>
  );
}
