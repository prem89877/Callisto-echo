"use client";

import { useSyncExternalStore } from "react";
import { isApplePlatform } from "@/lib/platform";

const subscribe = () => () => {};

function readIsApple(): boolean {
  const withData = navigator as Navigator & { userAgentData?: { platform?: string } };
  return isApplePlatform(withData.userAgentData?.platform || navigator.platform, navigator.userAgent);
}

/** True on macOS/iOS. The server render assumes Ctrl; the client corrects it right after hydration. */
export function useIsApple(): boolean {
  return useSyncExternalStore(subscribe, readIsApple, () => false);
}
