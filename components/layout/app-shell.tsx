"use client";

import { useCallback, useState, type ReactNode } from "react";
import { Header } from "@/components/layout/header";
import { MobileDrawer } from "@/components/layout/mobile-drawer";
import { Sidebar } from "@/components/layout/sidebar";

interface AppShellProps {
  title: string;
  children: ReactNode;
}

export function AppShell({ title, children }: AppShellProps) {
  const [navigationOpen, setNavigationOpen] = useState(false);
  const closeNavigation = useCallback(() => setNavigationOpen(false), []);

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      <aside className="hidden w-72 shrink-0 border-r border-border bg-surface lg:block">
        <Sidebar />
      </aside>

      <MobileDrawer open={navigationOpen} onClose={closeNavigation}>
        <Sidebar onNavigate={closeNavigation} />
      </MobileDrawer>

      <div className="flex min-w-0 flex-1 flex-col">
        <Header title={title} onOpenNavigation={() => setNavigationOpen(true)} />
        <main className="min-h-0 flex-1">{children}</main>
      </div>
    </div>
  );
}
