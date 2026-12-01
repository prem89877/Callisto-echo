import { cn } from "@/lib/utils";

export function ThinkingDots({ className }: { className?: string }) {
  return (
    <span aria-hidden className={cn("inline-flex items-center gap-1", className)}>
      {[0, 1, 2].map((dot) => (
        <span
          key={dot}
          className="size-1.5 animate-pulse rounded-full bg-accent motion-reduce:animate-none"
          style={{ animationDelay: `${dot * 200}ms` }}
        />
      ))}
    </span>
  );
}

/** Announcements come from the conversation's GenerationIndicator, so this is purely visual. */
export function ThinkingIndicator({ label = "Thinking", className }: { label?: string; className?: string }) {
  return (
    <div className={cn("flex items-center gap-2.5 py-1 text-sm text-muted", className)}>
      <ThinkingDots />
      <span>{label}…</span>
    </div>
  );
}
