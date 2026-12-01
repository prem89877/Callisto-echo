"use client";

import { useEffect, useRef } from "react";
import { registerOverlay } from "@/lib/overlay-stack";

/**
 * Registers an open overlay so Escape closes the topmost one.
 * `onClose` may change on every render; the latest one is always used.
 */
export function useOverlay(open: boolean, onClose: () => void, modal = false) {
  const closeRef = useRef(onClose);

  useEffect(() => {
    closeRef.current = onClose;
  });

  useEffect(() => {
    if (!open) return;
    const unregister = registerOverlay(() => closeRef.current(), { modal });
    return () => {
      unregister();
    };
  }, [open, modal]);
}
