import type { RefObject } from "react";
import { Menu } from "lucide-react";
import { ShortcutsHelp } from "@/components/layout/shortcuts-help";
import { ThemeToggle } from "@/components/theme/theme-toggle";
import { Button } from "@/components/ui/button";

interface HeaderProps {
  title: string;
  onOpenNavigation: () => void;
  /** Mirrors the drawer state for assistive technology. */
  navigationOpen?: boolean;
  /** Lets the drawer return focus to the menu button when it closes. */
  menuButtonRef?: RefObject<HTMLButtonElement | null>;
}

export function Header({ title, onOpenNavigation, navigationOpen = false, menuButtonRef }: HeaderProps) {
  return (
    <header
      className={
        // Clears the notch / status bar when the page is drawn edge to edge; shorter on a landscape phone.
        "flex h-[calc(3.5rem+env(safe-area-inset-top))] shrink-0 items-center gap-1 border-b border-border px-3 pt-[env(safe-area-inset-top)] sm:gap-2 sm:px-5 phone-landscape:h-[calc(2.75rem+env(safe-area-inset-top))]"
      }
    >
      <Button
        ref={menuButtonRef}
        variant="ghost"
        size="icon"
        className="lg:hidden"
        aria-label="Open navigation"
        aria-haspopup="dialog"
        aria-expanded={navigationOpen}
        onClick={onOpenNavigation}
      >
        <Menu className="size-5" aria-hidden />
      </Button>
      <h1 className="min-w-0 flex-1 truncate text-sm font-medium">{title}</h1>
      <ShortcutsHelp />
      <ThemeToggle />
    </header>
  );
}
