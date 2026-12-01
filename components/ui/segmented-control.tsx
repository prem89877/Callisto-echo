import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  icon?: LucideIcon;
}

interface SegmentedControlProps<T extends string> {
  options: readonly SegmentedOption<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  /** Hides the text labels and keeps them available to assistive technology. */
  iconOnly?: boolean;
  className?: string;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  iconOnly = false,
  className,
}: SegmentedControlProps<T>) {
  return (
    <div
      role="group"
      aria-label={ariaLabel}
      className={cn("inline-flex items-center gap-0.5 rounded-full border border-border bg-surface p-0.5", className)}
    >
      {options.map(({ value: optionValue, label, icon: Icon }) => {
        const selected = optionValue === value;
        return (
          <button
            key={optionValue}
            type="button"
            aria-pressed={selected}
            aria-label={iconOnly ? label : undefined}
            title={iconOnly ? label : undefined}
            onClick={() => onChange(optionValue)}
            className={cn(
              "inline-flex h-7 coarse:h-10 shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-full text-xs font-medium transition-colors",
              "focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent",
              iconOnly ? "w-8 coarse:w-9" : "px-3",
              selected ? "bg-background text-foreground shadow-sm" : "text-muted hover:text-foreground",
            )}
          >
            {Icon && <Icon className="size-3.5" aria-hidden />}
            {!iconOnly && label}
          </button>
        );
      })}
    </div>
  );
}
