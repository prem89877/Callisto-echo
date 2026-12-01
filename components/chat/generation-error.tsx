import { CircleAlert } from "lucide-react";
import { RetryControl } from "@/components/chat/retry-control";

const defaultMessage = "Something went wrong while generating this response.";

interface GenerationErrorProps {
  message?: string;
  onRetry?: () => void;
  retryDisabled?: boolean;
}

export function GenerationError({ message = defaultMessage, onRetry, retryDisabled = false }: GenerationErrorProps) {
  return (
    <div role="alert" className="rounded-xl border border-danger/30 bg-danger/5 px-4 py-3 text-sm">
      <div className="flex items-start gap-3">
        <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
        <div className="min-w-0">
          <p className="font-medium text-danger">Response failed</p>
          <p className="mt-0.5 [overflow-wrap:anywhere]">{message}</p>
          <p className="mt-1 text-muted">
            {retryDisabled
              ? "Wait for the current response to finish before retrying."
              : "Your conversation is unchanged. Try again or send a new message."}
          </p>
        </div>
      </div>
      <div className="mt-3 pl-7">
        <RetryControl onRetry={onRetry} disabled={retryDisabled} />
      </div>
    </div>
  );
}
