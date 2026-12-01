"use client";

import { useEffect, type RefObject } from "react";

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

interface ModalFocusOptions {
  open: boolean;
  panelRef: RefObject<HTMLElement | null>;
  /** The control that opened the modal. Safari and Firefox on Mac do not focus buttons on click, so name it explicitly. */
  returnFocusRef?: RefObject<HTMLElement | null>;
}

/**
 * Keyboard behaviour shared by modal overlays:
 * moves focus inside, keeps Tab inside, locks page scroll, and gives focus back when it closes.
 * Escape is handled separately through useOverlay.
 */
export function useModalFocus({ open, panelRef, returnFocusRef }: ModalFocusOptions) {
  useEffect(() => {
    if (!open) return;

    const panel = panelRef.current;
    const active = document.activeElement;
    const opener = returnFocusRef?.current ?? (active instanceof HTMLElement && active !== document.body ? active : null);
    panel?.querySelector<HTMLElement>(FOCUSABLE)?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Tab" || !panel) return;

      const items = Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE));
      if (items.length === 0) {
        event.preventDefault();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      } else if (!panel.contains(document.activeElement)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
      // Give focus back, unless something else (for example the command input) deliberately took it.
      const now = document.activeElement;
      const focusLost = !now || now === document.body || !!panel?.contains(now);
      if (focusLost && opener?.isConnected) opener.focus();
    };
  }, [open, panelRef, returnFocusRef]);
}
