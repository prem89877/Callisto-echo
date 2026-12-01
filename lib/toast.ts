export type ToastVariant = "success" | "error" | "info";

export interface ToastItem {
  id: string;
  message: string;
  variant: ToastVariant;
  durationMs: number;
  dedupeKey?: string;
  createdAt: number;
}

export interface ToastInput {
  id?: string;
  message: string;
  variant?: ToastVariant;
  durationMs?: number;
  dedupeKey?: string;
}

export const MAX_VISIBLE_TOASTS = 3;

export const DEFAULT_TOAST_DURATION_MS: Record<ToastVariant, number> = {
  info: 3500,
  success: 3500,
  error: 5000,
};

let toastSequence = 0;

function defaultId(): string {
  toastSequence += 1;
  return `toast-${toastSequence}`;
}

/**
 * Adds or refreshes a toast in the queue while enforcing de-duplication and a visible cap.
 * Returns null in `added` if the message is empty after trimming.
 */
export function enqueueToast(
  queue: readonly ToastItem[],
  input: ToastInput,
  now = Date.now(),
  makeId: () => string = defaultId,
): { queue: ToastItem[]; added: ToastItem | null } {
  const message = input.message.trim();
  if (!message) {
    return { queue: [...queue], added: null };
  }

  const variant: ToastVariant = input.variant ?? "info";
  const durationMs = input.durationMs ?? DEFAULT_TOAST_DURATION_MS[variant];
  const dedupeKey = input.dedupeKey?.trim() || undefined;

  const existingIndex = queue.findIndex((item) =>
    dedupeKey ? item.dedupeKey === dedupeKey : item.message === message && item.variant === variant,
  );

  if (existingIndex !== -1) {
    const existing = queue[existingIndex];
    const refreshed: ToastItem = {
      ...existing,
      message,
      variant,
      durationMs,
      dedupeKey: dedupeKey ?? existing.dedupeKey,
      createdAt: now,
    };
    const next = queue.filter((_, index) => index !== existingIndex);
    next.push(refreshed);
    return {
      queue: next.slice(-MAX_VISIBLE_TOASTS),
      added: refreshed,
    };
  }

  const item: ToastItem = {
    id: input.id ?? makeId(),
    message,
    variant,
    durationMs,
    dedupeKey,
    createdAt: now,
  };

  const next = [...queue, item];
  return {
    queue: next.slice(-MAX_VISIBLE_TOASTS),
    added: item,
  };
}

export function dismissToast(queue: readonly ToastItem[], id: string): ToastItem[] {
  return queue.filter((item) => item.id !== id);
}

export function clearToasts(): ToastItem[] {
  return [];
}

export function getVisibleToasts(queue: readonly ToastItem[], max = MAX_VISIBLE_TOASTS): readonly ToastItem[] {
  if (max <= 0) return [];
  return queue.slice(-max);
}
