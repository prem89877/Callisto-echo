"use client";

import { Check, CircleAlert, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useCopyToClipboard } from "@/hooks/use-copy-to-clipboard";
import { cn } from "@/lib/utils";

interface CodeBlockProps {
  code: string;
  /** The fence info string, e.g. "ts" or "ts title". Only the first word is shown. */
  language?: string;
}

export function CodeBlock({ code, language }: CodeBlockProps) {
  const { copyState, copy } = useCopyToClipboard();
  const label = language?.trim().split(/\s+/)[0] || "text";
  const CopyIcon = copyState === "copied" ? Check : copyState === "failed" ? CircleAlert : Copy;
  const buttonText = copyState === "copied" ? "Copied" : copyState === "failed" ? "Copy failed" : "Copy";

  return (
    <figure className="min-w-0 max-w-full overflow-hidden rounded-xl border border-border bg-surface">
      <figcaption className="flex items-center justify-between gap-3 border-b border-border py-1 pl-4 pr-1.5">
        <span className="min-w-0 truncate font-mono text-xs text-muted">{label}</span>
        <Button
          variant="ghost"
          size="sm"
          aria-label="Copy code"
          onClick={() => copy(code)}
          className="text-xs text-muted hover:text-foreground"
        >
          <CopyIcon className={cn("size-3.5", copyState === "failed" && "text-danger")} aria-hidden />
          {buttonText}
        </Button>
      </figcaption>
      {/* Long lines scroll inside the block; focusable so keyboard users can scroll too. */}
      <pre
        tabIndex={0}
        aria-label={`${label} code`}
        className="overflow-x-auto px-4 py-3 font-mono text-[13px] leading-6 [overflow-wrap:normal] focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-accent"
      >
        <code>{code}</code>
      </pre>
      <span role="status" className="sr-only">
        {copyState === "copied" ? "Code copied to clipboard" : copyState === "failed" ? "Could not copy the code" : ""}
      </span>
    </figure>
  );
}
