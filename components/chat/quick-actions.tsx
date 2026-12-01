"use client";

import { useId, useRef, useState, type KeyboardEvent, type MouseEvent } from "react";
import {
  Ban,
  BellPlus,
  ChevronDown,
  Hotel,
  MessageSquareWarning,
  Plane,
  Receipt,
  ShoppingBasket,
  TrainFront,
  Undo2,
  Wallet,
  Zap,
  type LucideIcon,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast-provider";
import { quickActions, type QuickAction, type QuickActionId } from "@/config/quick-actions";
import { useOverlay } from "@/hooks/use-overlay";
import { cn } from "@/lib/utils";

const icons: Record<QuickActionId, LucideIcon> = {
  "track-return": Undo2,
  "check-refund": Wallet,
  "explore-cancellation": Ban,
  "search-flights": Plane,
  "search-hotels": Hotel,
  "search-trains": TrainFront,
  "add-grocery": ShoppingBasket,
  "check-bills": Receipt,
  "bill-reminder": BellPlus,
  "track-complaint": MessageSquareWarning,
};

interface QuickActionsProps {
  /** "full" is the welcome-screen block; "compact" is a collapsed bar for an active conversation. */
  variant: "full" | "compact";
  /** Sends the command through the normal chat flow. Return false when it was not accepted. */
  onAction: (command: string) => boolean | void;
  /** A response is pending: actions are paused so a repeated tap cannot send twice. */
  busy?: boolean;
  /** The whole input is off. */
  disabled?: boolean;
  /** Called after a keyboard-triggered action, so focus can return to the input. */
  onKeyboardAction?: () => void;
  className?: string;
}

export function QuickActions({ variant, onAction, busy = false, disabled = false, onKeyboardAction, className }: QuickActionsProps) {
  const [showMore, setShowMore] = useState(false);
  const [open, setOpen] = useState(false);
  const listId = useId();
  const panelId = useId();
  const toggleRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const { info } = useToast();

  const paused = busy || disabled;
  const compact = variant === "compact";
  const hasMore = quickActions.some((action) => !action.primary);

  function closePanel() {
    // If focus was inside the panel it is about to be hidden, so hand it back to the bar's button.
    const hadFocus = panelRef.current?.contains(document.activeElement);
    setOpen(false);
    if (hadFocus) toggleRef.current?.focus();
  }

  // Escape closes the open compact panel.
  useOverlay(compact && open, closePanel);

  /** Arrow keys, Home and End move between the visible actions (Tab still visits each one too). */
  function handleListKeyDown(event: KeyboardEvent<HTMLUListElement>) {
    const moves: Record<string, number> = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
    if (!(event.key in moves) && event.key !== "Home" && event.key !== "End") return;
    if (event.shiftKey || event.altKey || event.ctrlKey || event.metaKey) return;

    const buttons = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>("button")).filter(
      (button) => !button.closest("li")?.classList.contains("hidden"),
    );
    const index = buttons.findIndex((button) => button === document.activeElement);
    if (index === -1) return;

    event.preventDefault();
    const last = buttons.length - 1;
    const next =
      event.key === "Home" ? 0 : event.key === "End" ? last : (index + moves[event.key] + buttons.length) % buttons.length;
    buttons[next]?.focus();
  }

  function run(action: QuickAction, event: MouseEvent<HTMLButtonElement>) {
    // aria-disabled (not disabled) keeps keyboard focus on the button, so ignore the click here.
    if (paused) {
      if (busy) {
        info("Wait for the current response to finish.", { dedupeKey: "quick-action-busy" });
      }
      return;
    }
    if (onAction(action.command) === false) return;
    info(`Quick action selected: ${action.label}`, { dedupeKey: "quick-action" });
    if (compact) setOpen(false); // the pressed button is hidden with the panel; the caller moves focus on
    // detail is 0 for keyboard activation. Taps do not pull focus, so the phone keyboard stays closed.
    if (event.detail === 0) onKeyboardAction?.();
  }

  const list = (
    <>
      <ul
        id={listId}
        onKeyDown={handleListKeyDown}
        className={cn("grid grid-cols-2 gap-2 sm:flex sm:flex-wrap", !compact && "sm:justify-center")}
      >
        {quickActions.map((action) => {
          const Icon = icons[action.id];
          return (
            <li key={action.id} className={cn(!action.primary && !showMore && "hidden", "min-w-0")}>
              <Button
                variant="outline"
                aria-disabled={paused || undefined}
                title={action.command}
                onClick={(event) => run(action, event)}
                className={cn(
                  // Labels wrap on phones (no clipped text) and stay on one line from sm up.
                  "h-auto min-h-11 w-full justify-start px-3 py-2 sm:h-11 sm:w-auto sm:justify-center sm:py-0",
                  "active:bg-foreground/10",
                  "aria-disabled:cursor-default aria-disabled:opacity-50 aria-disabled:hover:bg-transparent aria-disabled:active:scale-100",
                )}
              >
                <Icon className="size-4 shrink-0 text-accent" aria-hidden />
                <span className="text-left leading-snug sm:truncate">{action.label}</span>
              </Button>
            </li>
          );
        })}
      </ul>

      {hasMore && (
        <div className={cn("mt-2 flex", !compact && "justify-center")}>
          <Button
            variant="ghost"
            size="sm"
            aria-expanded={showMore}
            aria-controls={listId}
            onClick={() => setShowMore((current) => !current)}
            className="h-9 text-muted"
          >
            {showMore ? "Fewer actions" : "More actions"}
            <ChevronDown className={cn("size-3.5 transition-transform motion-reduce:transition-none", showMore && "rotate-180")} aria-hidden />
          </Button>
        </div>
      )}
    </>
  );

  if (!compact) {
    return (
      <section aria-label="Quick actions" className={cn("w-full text-left", className)}>
        <h3 className="mb-2 text-center text-xs font-medium text-muted">Quick actions</h3>
        {list}
      </section>
    );
  }

  return (
    <section aria-label="Quick actions" className={className}>
      <Button
        ref={toggleRef}
        variant="ghost"
        size="sm"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((current) => !current)}
        className="h-9 text-muted"
      >
        <Zap className="size-3.5" aria-hidden />
        Quick actions
        <ChevronDown className={cn("size-3.5 transition-transform motion-reduce:transition-none", open && "rotate-180")} aria-hidden />
      </Button>
      <div
        ref={panelRef}
        id={panelId}
        hidden={!open}
        className="mt-1 max-h-[min(15rem,40dvh)] overflow-y-auto overscroll-contain rounded-2xl border border-border bg-surface p-2 animate-overlay-panel-in motion-reduce:animate-none"
      >
        {list}
      </div>
    </section>
  );
}
