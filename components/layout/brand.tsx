import { AudioWaveform } from "lucide-react";
import { siteConfig } from "@/config/site";
import { cn } from "@/lib/utils";

/** The CALLISTO ECHO icon tile. Size and shape are set by the caller. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <span className={cn("flex shrink-0 items-center justify-center bg-accent text-on-accent", className)}>
      <AudioWaveform className="size-1/2" aria-hidden />
    </span>
  );
}

export function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <BrandMark className="size-8 rounded-lg" />
      <span className="text-sm font-semibold tracking-[0.14em]">{siteConfig.name}</span>
    </div>
  );
}
