import { Square } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/tooltip";

/** Stops the local simulation only. There is no real request to cancel yet. */
export function StopGenerationButton({ onStop }: { onStop: () => void }) {
  return (
    <Tooltip label="Stop generating (Esc)" align="end">
      <Button variant="primary" size="icon-round" aria-label="Stop generating" onClick={onStop}>
        <Square className="size-3.5 fill-current" aria-hidden />
      </Button>
    </Tooltip>
  );
}
