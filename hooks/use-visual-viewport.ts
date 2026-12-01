"use client";

import { useEffect } from "react";
import { trackViewport, type ViewportTracker } from "@/lib/viewport";

/**
 * Keeps the app usable while the phone keyboard is open.
 *
 * Chromium resizes the page itself (see `interactiveWidget` in app/layout.tsx). iOS Safari does not:
 * it slides the page up and can push the header off screen. While a keyboard is detected this sets
 * `data-keyboard="open"` on <html> plus --app-height / --app-offset-top, which globals.css uses to
 * fit the app shell to the visible area. Nothing changes on desktop.
 */
export function useVisualViewport() {
  useEffect(() => {
    const viewport = window.visualViewport;
    if (!viewport) return;

    const root = document.documentElement;
    const coarse = window.matchMedia("(pointer: coarse)");
    let tracker: ViewportTracker | null = null;

    const clear = () => {
      delete root.dataset.keyboard;
      root.style.removeProperty("--app-height");
      root.style.removeProperty("--app-offset-top");
    };

    const update = () => {
      const result = trackViewport(tracker, {
        width: window.innerWidth,
        height: viewport.height,
        offsetTop: viewport.offsetTop,
        scale: viewport.scale,
        coarsePointer: coarse.matches,
      });
      tracker = result.tracker;

      if (!result.keyboardOpen) {
        clear();
        return;
      }
      root.dataset.keyboard = "open";
      root.style.setProperty("--app-height", `${result.height}px`);
      root.style.setProperty("--app-offset-top", `${result.offsetTop}px`);
    };

    update();
    viewport.addEventListener("resize", update);
    viewport.addEventListener("scroll", update);
    return () => {
      viewport.removeEventListener("resize", update);
      viewport.removeEventListener("scroll", update);
      clear();
    };
  }, []);
}
