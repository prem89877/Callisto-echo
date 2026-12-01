"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { copyToClipboard } from "@/lib/clipboard";

export type CopyState = "idle" | "copied" | "failed";

const RESET_DELAY_MS = 2000;

/** Copy action with short-lived "copied" / "failed" feedback. Returns the real clipboard result. */
export function useCopyToClipboard() {
  const [copyState, setCopyState] = useState<CopyState>("idle");
  const resetTimer = useRef<ReturnType<typeof setTimeout>>(undefined);

  useEffect(() => () => clearTimeout(resetTimer.current), []);

  const copy = useCallback(async (text: string): Promise<boolean> => {
    const copied = await copyToClipboard(text);
    setCopyState(copied ? "copied" : "failed");
    clearTimeout(resetTimer.current);
    resetTimer.current = setTimeout(() => setCopyState("idle"), RESET_DELAY_MS);
    return copied;
  }, []);

  return { copyState, copy };
}
