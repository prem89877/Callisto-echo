"use client";

import { useSyncExternalStore } from "react";
import { cn } from "@/lib/utils";

const formatter = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });

function formatTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : formatter.format(date);
}

const subscribe = () => () => {};

/** Renders in the viewer's locale and time zone, without a server/client hydration mismatch. */
export function MessageTimestamp({ iso, className }: { iso: string; className?: string }) {
  const label = useSyncExternalStore(subscribe, () => formatTime(iso), () => "");

  return (
    <time dateTime={iso} className={cn("text-xs text-muted", className)}>
      {label}
    </time>
  );
}
