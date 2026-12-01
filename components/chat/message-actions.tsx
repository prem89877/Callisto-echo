"use client";

import { Check, CircleAlert, Copy, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast-provider";
import { Tooltip } from "@/components/ui/tooltip";
import { useCopyToClipboard, type CopyState } from "@/hooks/use-copy-to-clipboard";
import { cn } from "@/lib/utils";

const copyLabels: Record<CopyState, string> = {
  idle: "Copy response",
  copied: "Copied",
  failed: "Copy failed",
};

interface MessageActionsProps {
  /** The full text of the message; this is what Copy puts on the clipboard. */
  text: string;
  className?: string;
}

export function MessageActions({ text, className }: MessageActionsProps) {
  const { copyState, copy } = useCopyToClipboard();
  const { success, error } = useToast();

  const CopyIcon = copyState === "copied" ? Check : copyState === "failed" ? CircleAlert : Copy;

  async function handleCopy() {
    const copied = await copy(text);
    if (copied) {
      success("Copied to clipboard", { dedupeKey: "clipboard-copy" });
    } else {
      error("Could not copy to clipboard. Check browser permissions.", { dedupeKey: "clipboard-copy" });
    }
  }

  return (
    <div role="toolbar" aria-label="Response actions" className={cn("-ml-2 flex items-center gap-0.5", className)}>
      <Tooltip label={copyLabels[copyState]}>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Copy response"
          onClick={handleCopy}
          className={cn("text-muted hover:text-foreground", copyState === "copied" && "text-accent")}
        >
          <CopyIcon className={cn("size-4", copyState === "failed" && "text-danger")} aria-hidden />
        </Button>
      </Tooltip>
      <Tooltip label="Regenerate is not connected yet">
        <Button variant="ghost" size="icon-sm" disabled aria-label="Regenerate response (not connected yet)" className="text-muted">
          <RefreshCw className="size-4" aria-hidden />
        </Button>
      </Tooltip>
      <span role="status" className="sr-only">
        {copyState === "copied" ? "Response copied to clipboard" : copyState === "failed" ? "Could not copy the response" : ""}
      </span>
    </div>
  );
}
