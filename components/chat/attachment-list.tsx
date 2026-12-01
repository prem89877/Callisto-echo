import { FileText, X } from "lucide-react";
import type { AttachedFile } from "@/types";

interface AttachmentListProps {
  files: readonly AttachedFile[];
  onRemove: (id: string) => void;
}

export function AttachmentList({ files, onRemove }: AttachmentListProps) {
  return (
    <div className="px-3 pt-3">
      <ul aria-label="Selected files" className="flex flex-wrap gap-2">
        {files.map((file) => (
          <li
            key={file.id}
            className="flex max-w-full items-center gap-1.5 rounded-lg border border-border bg-background py-1 pl-2 pr-1 text-xs"
          >
            <FileText className="size-3.5 shrink-0 text-muted" aria-hidden />
            <span className="max-w-48 truncate">{file.name}</span>
            <button
              type="button"
              aria-label={`Remove ${file.name}`}
              onClick={() => onRemove(file.id)}
              className="flex size-5 coarse:size-8 shrink-0 items-center justify-center rounded-md text-muted transition-colors hover:bg-foreground/5 hover:text-foreground focus-visible:outline-2 focus-visible:outline-accent"
            >
              <X className="size-3.5" aria-hidden />
            </button>
          </li>
        ))}
      </ul>
      <p className="mt-1.5 text-xs text-muted">Preview only · files are not uploaded</p>
    </div>
  );
}
