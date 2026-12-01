import { CircleAlert } from "lucide-react";

const defaultMessage = "Something went wrong while generating this response.";

export function MessageError({ message = defaultMessage }: { message?: string }) {
  return (
    <div
      role="alert"
      className="flex items-start gap-3 rounded-xl border border-danger/30 bg-danger/5 px-4 py-3 text-sm"
    >
      <CircleAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
      <div className="min-w-0">
        <p className="font-medium text-danger">Response failed</p>
        <p className="mt-0.5 [overflow-wrap:anywhere]">{message}</p>
      </div>
    </div>
  );
}
