"use client";

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { Toast } from "@/components/ui/toast";
import {
  clearToasts,
  dismissToast,
  enqueueToast,
  getVisibleToasts,
  type ToastInput,
  type ToastItem,
} from "@/lib/toast";

type ToastOptions = Omit<ToastInput, "message" | "variant">;

export interface ToastContextValue {
  toasts: readonly ToastItem[];
  toast: (input: ToastInput) => void;
  success: (message: string, options?: ToastOptions) => void;
  error: (message: string, options?: ToastOptions) => void;
  info: (message: string, options?: ToastOptions) => void;
  dismiss: (id: string) => void;
  clear: () => void;
}

const noopContext: ToastContextValue = {
  toasts: [],
  toast: () => {},
  success: () => {},
  error: () => {},
  info: () => {},
  dismiss: () => {},
  clear: () => {},
};

const ToastContext = createContext<ToastContextValue>(noopContext);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [queue, setQueue] = useState<ToastItem[]>([]);

  const toast = useCallback((input: ToastInput) => {
    setQueue((current) => enqueueToast(current, input).queue);
  }, []);

  const success = useCallback(
    (message: string, options?: ToastOptions) => toast({ ...options, message, variant: "success" }),
    [toast],
  );

  const error = useCallback(
    (message: string, options?: ToastOptions) => toast({ ...options, message, variant: "error" }),
    [toast],
  );

  const info = useCallback(
    (message: string, options?: ToastOptions) => toast({ ...options, message, variant: "info" }),
    [toast],
  );

  const dismiss = useCallback((id: string) => {
    setQueue((current) => dismissToast(current, id));
  }, []);

  const clear = useCallback(() => {
    setQueue(clearToasts());
  }, []);

  const visibleToasts = useMemo(() => getVisibleToasts(queue), [queue]);

  const value = useMemo<ToastContextValue>(
    () => ({ toasts: visibleToasts, toast, success, error, info, dismiss, clear }),
    [visibleToasts, toast, success, error, info, dismiss, clear],
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        aria-label="Notifications"
        className="pointer-events-none fixed inset-x-[max(0.75rem,env(safe-area-inset-left))] top-[max(0.75rem,env(safe-area-inset-top))] z-[80] flex flex-col items-center gap-2 sm:left-auto sm:right-[max(1rem,env(safe-area-inset-right))] sm:w-full sm:max-w-sm sm:items-end"
      >
        {visibleToasts.map((item) => (
          <Toast key={item.id} toast={item} onDismiss={dismiss} />
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}
