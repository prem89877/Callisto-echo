"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, CircleAlert, Info, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { ToastItem, ToastVariant } from "@/lib/toast";
import { cn } from "@/lib/utils";

const variantIcons: Record<ToastVariant, typeof Info> = {
  success: CheckCircle2,
  error: CircleAlert,
  info: Info,
};

const variantIconStyles: Record<ToastVariant, string> = {
  success: "text-accent",
  error: "text-danger",
  info: "text-muted",
};

interface ToastProps {
  toast: ToastItem;
  onDismiss: (id: string) => void;
}

export function Toast({ toast, onDismiss }: ToastProps) {
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused || toast.durationMs <= 0) return;
    const timer = setTimeout(() => onDismiss(toast.id), toast.durationMs);
    return () => clearTimeout(timer);
  }, [paused, toast.id, toast.durationMs, toast.createdAt, onDismiss]);

  const Icon = variantIcons[toast.variant];
  const isError = toast.variant === "error";

  return (
    <div
      role={isError ? "alert" : "status"}
      aria-live={isError ? "assertive" : "polite"}
      aria-atomic="true"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      className={cn(
        "pointer-events-auto flex w-full items-start gap-2.5 rounded-xl border bg-surface px-3.5 py-2.5 text-sm text-foreground shadow-lg",
        "animate-toast-in motion-reduce:animate-none",
        isError ? "border-danger/35" : "border-border",
      )}
    >
      <Icon className={cn("mt-0.5 size-4 shrink-0", variantIconStyles[toast.variant])} aria-hidden />
      <p className="min-w-0 flex-1 leading-snug [overflow-wrap:anywhere]">{toast.message}</p>
      <Button
        variant="ghost"
        size="icon-sm"
        aria-label="Dismiss notification"
        onClick={() => onDismiss(toast.id)}
        className="-mr-1.5 -mt-1 size-7 shrink-0 text-muted hover:text-foreground"
      >
        <X className="size-3.5" aria-hidden />
      </Button>
    </div>
  );
}
