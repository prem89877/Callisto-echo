"use client";

import { useRef } from "react";
import { Paperclip } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/tooltip";

interface AttachmentButtonProps {
  /** Receives the names of the chosen files. The files themselves are never read or uploaded. */
  onSelect: (fileNames: string[]) => void;
  disabled?: boolean;
}

export function AttachmentButton({ onSelect, disabled }: AttachmentButtonProps) {
  const inputRef = useRef<HTMLInputElement>(null);

  return (
    <>
      <Tooltip label="Attach files (preview only)" align="start">
        <Button
          variant="ghost"
          size="icon-round"
          disabled={disabled}
          aria-label="Attach files (preview only)"
          onClick={() => inputRef.current?.click()}
        >
          <Paperclip className="size-4.5" aria-hidden />
        </Button>
      </Tooltip>
      <input
        ref={inputRef}
        type="file"
        multiple
        tabIndex={-1}
        aria-hidden
        data-testid="attachment-input"
        className="sr-only"
        onChange={(event) => {
          onSelect(Array.from(event.target.files ?? [], (file) => file.name));
          event.target.value = "";
        }}
      />
    </>
  );
}
