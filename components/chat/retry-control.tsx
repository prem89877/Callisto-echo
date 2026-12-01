import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";

interface RetryControlProps {
  /** Without a handler the control is shown but disabled. */
  onRetry?: () => void;
  disabled?: boolean;
  label?: string;
}

export function RetryControl({ onRetry, disabled = false, label = "Try again" }: RetryControlProps) {
  const unavailable = disabled || !onRetry;

  return (
    <Button
      variant="outline"
      size="sm"
      onClick={onRetry}
      disabled={unavailable}
      aria-label={unavailable ? `${label} (currently unavailable)` : `${label} to regenerate response`}
    >
      <RefreshCw className="size-3.5" aria-hidden />
      {label}
    </Button>
  );
}
