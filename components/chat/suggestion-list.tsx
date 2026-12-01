"use client";

import { memo } from "react";
import { Lightbulb, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

interface SuggestionListProps {
  suggestions: readonly string[];
  /** Called with the suggestion text. The input decides what to do with it. */
  onSelect: (text: string) => void;
  onDismiss: () => void;
  className?: string;
}

/**
 * A small row of command suggestions. One scrollable line on phones, wrapping on larger screens.
 * Buttons keep the textarea focused on pointer press, so the list does not vanish before the click lands.
 */
export const SuggestionList = memo(function SuggestionList({
  suggestions,
  onSelect,
  onDismiss,
  className,
}: SuggestionListProps) {
  if (suggestions.length === 0) return null;

  return (
    <section aria-label="Suggested commands" className={cn("mb-2 phone-landscape:hidden animate-message-in motion-reduce:animate-none", className)}>
      <div className="mb-1.5 flex items-center justify-between gap-2 px-1">
        <p className="flex items-center gap-1.5 text-xs font-medium text-muted">
          <Lightbulb className="size-3.5" aria-hidden />
          Try saying
        </p>
        <Tooltip label="Hide suggestions" align="end">
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label="Dismiss suggestions"
            onMouseDown={(event) => event.preventDefault()}
            onClick={onDismiss}
            className="-my-1 size-7 text-muted"
          >
            <X className="size-3.5" aria-hidden />
          </Button>
        </Tooltip>
      </div>

      <ul className="-mx-4 flex gap-2 overflow-x-auto px-4 pb-1 [scrollbar-width:none] sm:mx-0 sm:flex-wrap sm:overflow-visible sm:px-0">
        {suggestions.map((text) => (
          <li key={text} className="max-w-[85%] shrink-0 sm:max-w-full">
            <button
              type="button"
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => onSelect(text)}
              className={cn(
                "block max-w-full truncate rounded-full border border-border bg-surface px-3.5 py-2 coarse:py-3 text-left text-sm text-foreground",
                "transition-[color,background-color,border-color,transform] duration-150 hover:border-accent/50 hover:bg-foreground/5 active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100",
                "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
              )}
            >
              {text}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
});
