import type { ButtonHTMLAttributes } from "react";
import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

interface NavItemProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  icon: LucideIcon;
  label: string;
}

export function NavItem({ icon: Icon, label, className, ...props }: NavItemProps) {
  return (
    <button
      type="button"
      className={cn(
        "flex h-9 w-full coarse:h-11 items-center gap-2.5 rounded-lg px-2.5 text-sm text-foreground transition-colors hover:bg-foreground/5",
        "focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-accent",
        className,
      )}
      {...props}
    >
      <Icon className="size-4 shrink-0 text-muted" aria-hidden />
      <span className="truncate">{label}</span>
    </button>
  );
}
