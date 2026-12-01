import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

/** A keyboard key cap. */
export function Kbd({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return (
    <kbd
      className={cn(
        "inline-flex min-w-6 items-center justify-center rounded-md border border-border bg-surface px-1.5 py-0.5 font-sans text-xs font-medium text-foreground",
        className,
      )}
      {...props}
    />
  );
}
