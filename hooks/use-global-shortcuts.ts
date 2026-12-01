"use client";

import { useEffect } from "react";
import { useIsApple } from "@/hooks/use-platform";
import { closeTopmostOverlay, hasOpenModal } from "@/lib/overlay-stack";
import { matchShortcut, shouldHandleShortcut } from "@/lib/shortcuts";
import type { WorkspaceActions } from "@/lib/workspace-actions";

/**
 * App-wide shortcuts:
 * - Escape closes the topmost open overlay.
 * - Ctrl/Cmd+K focuses the command input; Ctrl/Cmd+Shift+O starts a new conversation.
 * The two combinations work inside the command input but not inside other text fields,
 * and stay quiet while a modal is open.
 */
export function useGlobalShortcuts(actions: WorkspaceActions) {
  const isApple = useIsApple();

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      // Another handler (for example Esc = stop generating) already used this key.
      if (event.defaultPrevented || event.isComposing) return;

      if (event.key === "Escape") {
        if (closeTopmostOverlay()) event.preventDefault();
        return;
      }

      const action = matchShortcut(event, isApple);
      if (!action || !shouldHandleShortcut(event.target) || hasOpenModal()) return;

      // Hold-to-repeat should not fire the action again, but the browser's own shortcut stays suppressed.
      event.preventDefault();
      if (event.repeat) return;

      if (action === "focus-input") actions.focusInput();
      else actions.newConversation();
    }

    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [actions, isApple]);
}
