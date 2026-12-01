"use client";

import { useCallback, useRef, useState, type ReactNode } from "react";
import { Header } from "@/components/layout/header";
import { MobileDrawer } from "@/components/layout/mobile-drawer";
import { Sidebar } from "@/components/layout/sidebar";
import { WorkspaceActionsProvider } from "@/components/workspace/workspace-actions-context";
import { useGlobalShortcuts } from "@/hooks/use-global-shortcuts";
import { useVisualViewport } from "@/hooks/use-visual-viewport";
import { createWorkspaceActions } from "@/lib/workspace-actions";

interface AppShellProps {
  title: string;
  children: ReactNode;
}

export function AppShell({ title, children }: AppShellProps) {
  const [navigationOpen, setNavigationOpen] = useState(false);
  const closeNavigation = useCallback(() => setNavigationOpen(false), []);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const [workspaceActions] = useState(createWorkspaceActions);

  useGlobalShortcuts(workspaceActions);
  useVisualViewport();

  return (
    <WorkspaceActionsProvider actions={workspaceActions}>
      <div className="app-shell flex overflow-hidden bg-background pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)] text-foreground">
        <a
          href="#main-content"
          className="fixed left-3 top-3 z-[60] -translate-y-20 rounded-lg bg-accent px-3 py-2 text-sm font-medium text-on-accent focus:translate-y-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-foreground motion-reduce:transition-none"
        >
          Skip to main content
        </a>
        <aside className="hidden w-72 shrink-0 border-r border-border bg-surface lg:block">
          <Sidebar />
        </aside>

        <MobileDrawer open={navigationOpen} onClose={closeNavigation} returnFocusRef={menuButtonRef}>
          <Sidebar onNavigate={closeNavigation} />
        </MobileDrawer>

        <div className="flex min-w-0 flex-1 flex-col">
          <Header
            title={title}
            onOpenNavigation={() => setNavigationOpen(true)}
            navigationOpen={navigationOpen}
            menuButtonRef={menuButtonRef}
          />
          <main id="main-content" tabIndex={-1} className="min-h-0 flex-1 focus:outline-none">
            {children}
          </main>
        </div>
      </div>
    </WorkspaceActionsProvider>
  );
}
