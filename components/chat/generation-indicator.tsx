import { Check, CircleAlert, LoaderCircle, Square } from "lucide-react";
import { ThinkingDots } from "@/components/chat/thinking-indicator";
import { GENERATION_STATUS_LABELS } from "@/lib/generation";
import { cn } from "@/lib/utils";
import type { GenerationState } from "@/types";

function StateIcon({ state }: { state: GenerationState }) {
  switch (state) {
    case "idle":
      return <span aria-hidden className="size-2 rounded-full bg-muted/60" />;
    case "thinking":
      return <ThinkingDots />;
    case "generating":
      return <LoaderCircle className="size-4 animate-spin text-accent motion-reduce:animate-none" aria-hidden />;
    case "streaming":
      return <span aria-hidden className="size-2 animate-pulse rounded-full bg-accent motion-reduce:animate-none" />;
    case "completed":
      return <Check className="size-4 text-accent" aria-hidden />;
    case "error":
      return <CircleAlert className="size-4 text-danger" aria-hidden />;
    case "stopped":
      return <Square className="size-3 fill-current" aria-hidden />;
  }
}

interface GenerationIndicatorProps {
  state: GenerationState;
  className?: string;
  /** False when another indicator already announces the same state, to avoid double announcements. */
  announce?: boolean;
}

/** One consistent visual for each of the seven generation states. */
export function GenerationIndicator({ state, className, announce = true }: GenerationIndicatorProps) {
  return (
    <div
      role={announce ? "status" : undefined}
      aria-live={announce ? "polite" : undefined}
      data-state={state}
      className={cn("flex min-h-6 items-center gap-2 text-sm text-muted transition-colors duration-150", className)}
    >
      <StateIcon state={state} />
      <span>{GENERATION_STATUS_LABELS[state]}</span>
    </div>
  );
}
