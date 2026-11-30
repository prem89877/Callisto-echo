import { History, Plus, Settings } from "lucide-react";
import { Brand } from "@/components/layout/brand";
import { NavItem } from "@/components/layout/nav-item";
import { TaskList } from "@/components/layout/task-list";
import { UserProfile } from "@/components/layout/user-profile";
import { Button } from "@/components/ui/button";
import { guestUser } from "@/config/user";
import type { Task } from "@/types";

interface SidebarProps {
  /** Called after a navigation action; the mobile drawer uses it to close itself. */
  onNavigate?: () => void;
}

// Task history is introduced in a later phase.
const recentTasks: readonly Task[] = [];

export function Sidebar({ onNavigate }: SidebarProps) {
  return (
    <nav aria-label="Primary" className="flex h-full min-h-0 w-full flex-col">
      <div className="flex h-14 shrink-0 items-center px-4">
        <Brand />
      </div>

      <div className="px-3 pb-2">
        <Button variant="primary" className="w-full" onClick={onNavigate}>
          <Plus className="size-4" aria-hidden />
          New task
        </Button>
      </div>

      <div className="px-3 pb-2">
        <NavItem icon={History} label="Task history" onClick={onNavigate} />
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-3 pb-3">
        <h2 className="px-2.5 pb-2 pt-3 text-xs font-medium uppercase tracking-wider text-muted">
          Recent tasks
        </h2>
        <TaskList tasks={recentTasks} onSelect={onNavigate} />
      </div>

      <div className="shrink-0 space-y-1 border-t border-border p-3">
        <NavItem icon={Settings} label="Settings" onClick={onNavigate} />
        <UserProfile user={guestUser} />
      </div>
    </nav>
  );
}
