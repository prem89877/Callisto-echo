import type { ReactNode } from "react";
import { DemoConversation } from "@/components/chat/demo-conversation";

interface WorkspaceProps {
  /** Optional side panel (e.g. artifacts) shown beside the conversation on large screens. */
  panel?: ReactNode;
}

export function Workspace({ panel }: WorkspaceProps) {
  return (
    <div className="flex h-full min-h-0">
      <section aria-label="Assistant workspace" className="flex min-w-0 flex-1 flex-col">
        <DemoConversation />
      </section>

      {panel && (
        <aside
          aria-label="Workspace panel"
          className="hidden h-full min-h-0 w-96 shrink-0 overflow-y-auto overscroll-contain border-l border-border bg-surface xl:block"
        >
          {panel}
        </aside>
      )}
    </div>
  );
}
