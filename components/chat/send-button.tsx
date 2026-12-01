import { ArrowUp, LoaderCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/tooltip";

interface SendButtonProps {
  /** True when there is nothing valid to send. */
  disabled?: boolean;
  /** True while a response is pending; sending is blocked. */
  loading?: boolean;
}

export function SendButton({ disabled = false, loading = false }: SendButtonProps) {
  const label = loading ? "Waiting for response" : disabled ? "Nothing to send yet" : "Send (Enter)";

  return (
    <Tooltip label={label} align="end">
      <Button
        type="submit"
        variant="primary"
        size="icon-round"
        disabled={disabled || loading}
        aria-busy={loading}
        aria-label={loading ? "Waiting for response" : "Send message"}
      >
        {loading ? (
          <LoaderCircle className="size-4 animate-spin motion-reduce:animate-none" aria-hidden />
        ) : (
          <ArrowUp className="size-4" aria-hidden />
        )}
      </Button>
    </Tooltip>
  );
}
