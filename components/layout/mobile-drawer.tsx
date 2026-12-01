"use client";

import { useEffect, useRef, type ReactNode, type RefObject } from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useModalFocus } from "@/hooks/use-modal-focus";
import { useOverlay } from "@/hooks/use-overlay";
import { cn } from "@/lib/utils";

interface MobileDrawerProps {
  open: boolean;
  onClose: () => void;
  /** The menu button; focus returns to it when the drawer closes. */
  returnFocusRef?: RefObject<HTMLElement | null>;
  children: ReactNode;
}

const DESKTOP_QUERY = "(min-width: 1024px)";

export function MobileDrawer({ open, onClose, returnFocusRef, children }: MobileDrawerProps) {
  const panelRef = useRef<HTMLDivElement>(null);

  // Escape (via the shared overlay stack), Tab trapping, scroll lock and focus return.
  useOverlay(open, onClose, true);
  useModalFocus({ open, panelRef, returnFocusRef });

  // The drawer is mobile-only: close it if the window grows to the desktop layout.
  useEffect(() => {
    if (!open) return;
    const desktop = window.matchMedia(DESKTOP_QUERY);
    const onBreakpoint = (event: MediaQueryListEvent) => {
      if (event.matches) onClose();
    };
    desktop.addEventListener("change", onBreakpoint);
    return () => desktop.removeEventListener("change", onBreakpoint);
  }, [open, onClose]);

  return (
    <div className="lg:hidden" inert={!open} aria-hidden={!open}>
      <div
        aria-hidden
        onClick={onClose}
        className={cn(
          "fixed inset-0 z-40 bg-foreground/40 transition-opacity duration-200 motion-reduce:transition-none",
          open ? "opacity-100" : "pointer-events-none opacity-0",
        )}
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="Navigation"
        className={cn(
          "fixed inset-y-0 left-0 z-50 flex w-72 max-w-[85vw] flex-col border-r border-border bg-surface",
          "pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] pt-[env(safe-area-inset-top)]",
          "transition-transform duration-200 ease-out motion-reduce:transition-none",
          // The shadow is only drawn while open, so a closed drawer leaves no smudge on the screen edge.
          open ? "translate-x-0 shadow-xl" : "-translate-x-full",
        )}
      >
        <Button
          variant="ghost"
          size="icon"
          aria-label="Close navigation"
          onClick={onClose}
          className="absolute right-2 top-[calc(0.625rem+env(safe-area-inset-top))]"
        >
          <X className="size-4" aria-hidden />
        </Button>
        {children}
      </div>
    </div>
  );
}
