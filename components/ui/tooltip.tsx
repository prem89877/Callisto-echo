import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

interface TooltipProps {
  label: string;
  children: ReactNode;
  /** "start" / "end" align the tooltip with the trigger's left / right edge, for controls near a screen edge. */
  align?: "center" | "start" | "end";
  className?: string;
}

/** CSS-only tooltip shown on hover and keyboard focus. The trigger must carry its own accessible name. */
export function Tooltip({ label, children, align = "center", className }: TooltipProps) {
  return (
    <span className={cn("group/tooltip relative inline-flex", className)}>
      {children}
      <span
        aria-hidden
        className={cn(
          "pointer-events-none absolute bottom-full z-10 mb-1.5 whitespace-nowrap rounded-md bg-foreground px-2 py-1 text-xs font-medium text-background shadow-sm",
          align === "end" ? "right-0" : align === "start" ? "left-0" : "left-1/2 -translate-x-1/2",
          "opacity-0 transition-opacity motion-reduce:transition-none",
          "group-hover/tooltip:opacity-100 group-has-[:focus-visible]/tooltip:opacity-100",
        )}
      >
        {label}
      </span>
    </span>
  );
}
