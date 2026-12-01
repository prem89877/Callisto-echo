import { cn } from "@/lib/utils";

const BAR_COUNT = 40;

function formatDuration(totalSeconds: number): string {
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${seconds.toString().padStart(2, "0")}`;
}

/** Visual-only recording state: a pulsing dot, an elapsed timer and an animated waveform. */
export function RecordingIndicator({ seconds, className }: { seconds: number; className?: string }) {
  return (
    <div role="status" className={cn("flex items-center gap-3", className)}>
      <span className="sr-only">Recording in progress. Preview only, nothing is recorded.</span>
      <span aria-hidden className="relative flex size-2.5 shrink-0">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-danger opacity-60 motion-reduce:animate-none" />
        <span className="relative inline-flex size-2.5 rounded-full bg-danger" />
      </span>
      <span aria-hidden className="text-sm font-medium tabular-nums">
        {formatDuration(seconds)}
      </span>
      <span aria-hidden className="flex h-6 min-w-0 flex-1 items-center gap-0.5 overflow-hidden">
        {Array.from({ length: BAR_COUNT }, (_, index) => (
          <span
            key={index}
            className={cn(
              "h-full w-0.5 shrink-0 animate-voice-bar rounded-full bg-accent motion-reduce:animate-none motion-reduce:scale-y-50",
              index >= 14 && "hidden sm:block",
            )}
            style={{ animationDelay: `-${(index * 137) % 1100}ms` }}
          />
        ))}
      </span>
    </div>
  );
}
