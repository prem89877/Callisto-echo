import { Mic } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/tooltip";

interface VoiceInputButtonProps {
  onClick: () => void;
  disabled?: boolean;
}

export function VoiceInputButton({ onClick, disabled }: VoiceInputButtonProps) {
  return (
    <Tooltip label="Voice input (preview only)" align="end">
      <Button
        variant="ghost"
        size="icon-round"
        disabled={disabled}
        aria-label="Start voice input (preview only)"
        onClick={onClick}
      >
        <Mic className="size-4.5" aria-hidden />
      </Button>
    </Tooltip>
  );
}
