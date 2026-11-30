import { Menu } from "lucide-react";
import { ThemeToggle } from "@/components/theme/theme-toggle";
import { Button } from "@/components/ui/button";

interface HeaderProps {
  title: string;
  onOpenNavigation: () => void;
}

export function Header({ title, onOpenNavigation }: HeaderProps) {
  return (
    <header className="flex h-14 shrink-0 items-center gap-2 border-b border-border px-3 sm:px-5">
      <Button
        variant="ghost"
        size="icon"
        className="lg:hidden"
        aria-label="Open navigation"
        onClick={onOpenNavigation}
      >
        <Menu className="size-5" aria-hidden />
      </Button>
      <p className="min-w-0 flex-1 truncate text-sm font-medium">{title}</p>
      <ThemeToggle />
    </header>
  );
}
