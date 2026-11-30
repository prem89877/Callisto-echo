"use client";

import { useCallback, useSyncExternalStore } from "react";
import { applyTheme, readStoredTheme, storeTheme, watchSystemTheme, type Theme } from "@/lib/theme";

const listeners = new Set<() => void>();

function notify() {
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  window.addEventListener("storage", listener);
  const stopWatching = watchSystemTheme(() => {
    applyTheme(readStoredTheme());
    listener();
  });
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", listener);
    stopWatching();
  };
}

const getServerSnapshot = (): Theme => "system";

export function useTheme() {
  const theme = useSyncExternalStore(subscribe, readStoredTheme, getServerSnapshot);

  const setTheme = useCallback((next: Theme) => {
    storeTheme(next);
    applyTheme(next);
    notify();
  }, []);

  return { theme, setTheme };
}
