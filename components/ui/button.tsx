import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

const variants = {
  primary: "bg-accent text-on-accent hover:bg-accent-secondary hover:text-on-accent-secondary",
  secondary: "bg-surface text-foreground hover:bg-foreground/5",
  outline: "border border-border text-foreground hover:bg-foreground/5",
  ghost: "text-foreground hover:bg-foreground/5",
} as const;

const sizes = {
  // On touch screens (coarse) targets grow to 40-44px; mouse layouts are unchanged.
  sm: "h-8 gap-1.5 rounded-lg px-3 text-sm coarse:h-10",
  md: "h-10 gap-2 rounded-xl px-4 text-sm coarse:h-11",
  icon: "size-9 rounded-lg coarse:size-11",
  "icon-sm": "size-8 rounded-lg coarse:size-10",
  "icon-round": "size-9 rounded-full coarse:size-11",
} as const;

export interface ButtonProps extends ComponentProps<"button"> {
  variant?: keyof typeof variants;
  size?: keyof typeof sizes;
}

export function Button({
  variant = "secondary",
  size = "md",
  type = "button",
  className,
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex shrink-0 items-center justify-center font-medium transition-[color,background-color,border-color,transform] duration-150",
        "active:scale-[0.98] motion-reduce:transition-none motion-reduce:active:scale-100",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
        "disabled:pointer-events-none disabled:opacity-50",
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    />
  );
}
