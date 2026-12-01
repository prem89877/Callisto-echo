/**
 * Pure logic behind the on-screen keyboard handling (see hooks/use-visual-viewport.ts).
 * Kept free of DOM access so it can be unit tested.
 */

/** A shrink smaller than this is browser chrome (address bar), not a keyboard. */
export const KEYBOARD_MIN_SHRINK_PX = 150;

export interface ViewportSample {
  /** Layout width. A change means rotation or a window resize, so the height baseline is reset. */
  width: number;
  /** Visible height (visualViewport.height). */
  height: number;
  offsetTop: number;
  /** Pinch-zoom scale; zoomed pages are left alone. */
  scale: number;
  /** Only touch devices have an on-screen keyboard. */
  coarsePointer: boolean;
}

export interface ViewportTracker {
  width: number;
  /** The tallest visible height seen at this width: the "keyboard closed" height. */
  baselineHeight: number;
}

export interface ViewportResult {
  tracker: ViewportTracker;
  keyboardOpen: boolean;
  height: number;
  offsetTop: number;
}

export function trackViewport(previous: ViewportTracker | null, sample: ViewportSample): ViewportResult {
  const sameWidth = previous !== null && previous.width === sample.width;
  const baselineHeight = sameWidth ? Math.max(previous.baselineHeight, sample.height) : sample.height;
  const tracker: ViewportTracker = { width: sample.width, baselineHeight };

  const zoomed = sample.scale > 1.01;
  const shrink = baselineHeight - sample.height;
  const keyboardOpen = sample.coarsePointer && !zoomed && shrink > KEYBOARD_MIN_SHRINK_PX;

  return {
    tracker,
    keyboardOpen,
    height: Math.round(sample.height),
    offsetTop: Math.max(0, Math.round(sample.offsetTop)),
  };
}
