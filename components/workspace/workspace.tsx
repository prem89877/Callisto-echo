import type { ReactNode } from "react";
import { Sparkles } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Badge } from "@/components/ui/badge";
import { siteConfig } from "@/config/site";

interface WorkspaceProps {
  /** Optional side panel (e.g. artifacts) shown beside the conversation on large screens. */
  panel?: ReactNode;
}

export function Workspace({ panel }: WorkspaceProps) {
  return (
    <div className="flex h-full min-h-0">
      <section aria-label="Assistant workspace" className="flex min-w-0 flex-1 flex-col">
        <div className="min-h-0 flex-1 overflow-y-auto">
          <Container size="md" className="flex min-h-full flex-col items-center justify-center py-10 text-center">
            <Badge>
              <Sparkles className="size-3.5" aria-hidden />
              One assistant for every task
            </Badge>
            <h1 className="mt-5 text-balance text-3xl font-semibold tracking-tight sm:text-4xl">
              Welcome to {siteConfig.name}
            </h1>
            <p className="mt-3 max-w-md text-pretty text-base leading-relaxed text-muted">
              Describe what you need done and let the assistant take it from there.
            </p>

            <div
              aria-label="Conversation"
              role="region"
              className="mt-10 w-full rounded-2xl border border-border bg-surface px-6 py-10"
            >
              <p className="text-sm font-medium">No conversation yet</p>
              <p className="mt-1 text-sm text-muted">Start a new task to begin.</p>
            </div>
          </Container>
        </div>

        <div className="shrink-0 pb-4 pt-2 sm:pb-6">
          <Container size="md">
            <div
              id="assistant-input-slot"
              className="flex h-24 items-center justify-center rounded-2xl border border-dashed border-border text-sm text-muted"
            >
              Assistant input area
            </div>
          </Container>
        </div>
      </section>

      {panel && (
        <aside className="hidden w-96 shrink-0 border-l border-border bg-surface xl:block">{panel}</aside>
      )}
    </div>
  );
}
