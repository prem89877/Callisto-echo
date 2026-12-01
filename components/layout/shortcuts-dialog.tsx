"use client";

import { Fragment, useRef, useId, type RefObject } from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";
import { shortcutGroups } from "@/config/shortcuts";
import { useIsApple } from "@/hooks/use-platform";
import { useModalFocus } from "@/hooks/use-modal-focus";
import { useOverlay } from "@/hooks/use-overlay";
import { keyLabel, spokenShortcut } from "@/lib/shortcuts";

interface ShortcutsDialogProps {
  onClose: () => void;
  /** The button that opened the dialog; focus returns to it on close. */
  returnFocusRef: RefObject<HTMLElement | null>;
}

/** Keyboard shortcuts reference. Rendered only while open. A bottom sheet on phones, a centred card on larger screens. */
export function ShortcutsDialog({ onClose, returnFocusRef }: ShortcutsDialogProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const isApple = useIsApple();

  useOverlay(true, onClose, true);
  useModalFocus({ open: true, panelRef, returnFocusRef });

  return (
    <div className="fixed inset-0 z-[70] flex items-end justify-center sm:items-center sm:p-4">
      <div
        aria-hidden
        onClick={onClose}
        className="absolute inset-0 bg-foreground/40 animate-overlay-fade motion-reduce:animate-none"
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="relative flex max-h-[85dvh] w-full flex-col rounded-t-2xl border border-border bg-background shadow-xl animate-overlay-panel-in motion-reduce:animate-none sm:max-w-md sm:rounded-2xl"
      >
        <div className="flex shrink-0 items-center justify-between gap-2 px-4 pb-2 pt-3">
          <h2 id={titleId} className="text-base font-semibold">
            Keyboard shortcuts
          </h2>
          <Button variant="ghost" size="icon" aria-label="Close keyboard shortcuts" onClick={onClose}>
            <X className="size-4" aria-hidden />
          </Button>
        </div>

        <div className="min-h-0 overflow-y-auto overscroll-contain px-4 pb-[max(1rem,env(safe-area-inset-bottom))]">
          <p className="mb-3 rounded-lg bg-surface px-3 py-2 text-sm text-muted sm:hidden">
            Keyboard shortcuts need a physical keyboard. On a touch screen, use the on-screen buttons instead.
          </p>

          {shortcutGroups.map((group) => (
            <section key={group.title} aria-label={group.title} className="mb-3 last:mb-0">
              <h3 className="pb-1 pt-2 text-xs font-medium uppercase tracking-wider text-muted">{group.title}</h3>
              <dl className="divide-y divide-border">
                {group.shortcuts.map((shortcut) => (
                  <div key={shortcut.id} className="flex items-center justify-between gap-4 py-2.5">
                    <dt className="min-w-0 text-sm">{shortcut.label}</dt>
                    <dd className="flex shrink-0 items-center gap-1">
                      <span className="sr-only">{spokenShortcut(shortcut.keys, isApple)}</span>
                      <span aria-hidden className="flex items-center gap-1">
                        {shortcut.keys.map((key, index) => (
                          <Fragment key={`${key}-${index}`}>
                            {index > 0 && <span className="text-xs text-muted">+</span>}
                            <Kbd>{keyLabel(key, isApple).text}</Kbd>
                          </Fragment>
                        ))}
                      </span>
                    </dd>
                  </div>
                ))}
              </dl>
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}
