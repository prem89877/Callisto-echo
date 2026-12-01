"use client";

import { useCallback, useRef, useState } from "react";
import { Keyboard } from "lucide-react";
import { ShortcutsDialog } from "@/components/layout/shortcuts-dialog";
import { Button } from "@/components/ui/button";

/** Header button that opens the keyboard shortcuts reference. */
export function ShortcutsHelp() {
  const [open, setOpen] = useState(false);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const close = useCallback(() => setOpen(false), []);

  return (
    <>
      <Button
        ref={buttonRef}
        variant="ghost"
        size="icon"
        aria-label="Keyboard shortcuts"
        aria-haspopup="dialog"
        aria-expanded={open}
        title="Keyboard shortcuts"
        onClick={() => setOpen(true)}
      >
        <Keyboard className="size-5" aria-hidden />
      </Button>
      {open && <ShortcutsDialog onClose={close} returnFocusRef={buttonRef} />}
    </>
  );
}
