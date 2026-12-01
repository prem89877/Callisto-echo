/**
 * Tracks open overlays (drawer, dialogs, suggestion panels) in the order they were opened,
 * so Escape can close the topmost one and global shortcuts can stay quiet behind a modal.
 */
interface OverlayEntry {
  close: () => void;
  /** Modal overlays make the rest of the page inert. */
  modal: boolean;
}

const stack: OverlayEntry[] = [];

/** Registers an open overlay. Returns a function that removes it again. */
export function registerOverlay(close: () => void, options: { modal?: boolean } = {}): () => void {
  const entry: OverlayEntry = { close, modal: options.modal ?? false };
  stack.push(entry);
  return () => {
    const index = stack.indexOf(entry);
    if (index !== -1) stack.splice(index, 1);
  };
}

/** Closes the most recently opened overlay. Returns true if there was one. */
export function closeTopmostOverlay(): boolean {
  const top = stack[stack.length - 1];
  if (!top) return false;
  top.close();
  return true;
}

export function hasOpenOverlay(): boolean {
  return stack.length > 0;
}

export function hasOpenModal(): boolean {
  return stack.some((entry) => entry.modal);
}
