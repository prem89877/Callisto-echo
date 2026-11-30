import { AudioWaveform } from "lucide-react";
import { siteConfig } from "@/config/site";

export function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <span className="flex size-8 items-center justify-center rounded-lg bg-accent text-on-accent">
        <AudioWaveform className="size-4.5" aria-hidden />
      </span>
      <span className="text-sm font-semibold tracking-[0.14em]">{siteConfig.name}</span>
    </div>
  );
}
