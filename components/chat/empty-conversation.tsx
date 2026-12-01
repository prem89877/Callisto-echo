import type { ReactNode } from "react";
import { Sparkles } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Badge } from "@/components/ui/badge";
import { siteConfig } from "@/config/site";

interface EmptyConversationProps {
  /** Optional content under the welcome text (e.g. quick actions). Replaces the placeholder box. */
  children?: ReactNode;
}

export function EmptyConversation({ children }: EmptyConversationProps) {
  return (
    <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden overscroll-contain">
      <Container
        size="md"
        className="flex min-h-full flex-col items-center justify-center py-6 text-center sm:py-10 animate-message-in motion-reduce:animate-none"
      >
        <Badge>
          <Sparkles className="size-3.5" aria-hidden />
          One assistant for every task
        </Badge>
        <h2 className="mt-5 text-balance text-3xl font-semibold tracking-tight sm:text-4xl">
          Welcome to {siteConfig.name}
        </h2>
        <p className="mt-3 max-w-md text-pretty text-base leading-relaxed text-muted">
          Describe what you need done below or pick a quick action to get started.
        </p>

        {children ? (
          <div className="mt-8 w-full">{children}</div>
        ) : (
          <div role="region" aria-label="Conversation" className="mt-10 w-full rounded-2xl border border-border bg-surface px-6 py-10">
            <p className="text-sm font-medium">No conversation yet</p>
            <p className="mt-1 text-sm text-muted">Type a task below, or pick a suggestion.</p>
          </div>
        )}
      </Container>
    </div>
  );
}
