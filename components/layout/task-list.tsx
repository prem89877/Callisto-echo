import { MessageSquare } from "lucide-react";
import type { Task } from "@/types";
import { NavItem } from "@/components/layout/nav-item";

interface TaskListProps {
  tasks: readonly Task[];
  onSelect?: (task: Task) => void;
}

export function TaskList({ tasks, onSelect }: TaskListProps) {
  if (tasks.length === 0) {
    return (
      <p className="rounded-lg border border-dashed border-border px-3 py-4 text-center text-xs leading-relaxed text-muted">
        Your recent tasks will appear here.
      </p>
    );
  }

  return (
    <ul className="space-y-0.5">
      {tasks.map((task) => (
        <li key={task.id}>
          <NavItem icon={MessageSquare} label={task.title} onClick={() => onSelect?.(task)} />
        </li>
      ))}
    </ul>
  );
}
