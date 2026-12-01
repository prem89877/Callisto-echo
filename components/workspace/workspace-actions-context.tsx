"use client";

import { createContext, useContext, useEffect, useRef, type ReactNode } from "react";
import { createWorkspaceActions, type WorkspaceActions, type WorkspaceHandlers } from "@/lib/workspace-actions";

const fallback = createWorkspaceActions();
const WorkspaceActionsContext = createContext<WorkspaceActions>(fallback);

export function WorkspaceActionsProvider({ actions, children }: { actions: WorkspaceActions; children: ReactNode }) {
  return <WorkspaceActionsContext.Provider value={actions}>{children}</WorkspaceActionsContext.Provider>;
}

export function useWorkspaceActions(): WorkspaceActions {
  return useContext(WorkspaceActionsContext);
}

/** Called by the workspace so shortcuts and the sidebar can reach it. Always uses the latest handlers. */
export function useRegisterWorkspaceHandlers(handlers: WorkspaceHandlers) {
  const actions = useWorkspaceActions();
  const latest = useRef(handlers);

  useEffect(() => {
    latest.current = handlers;
  });

  useEffect(
    () =>
      actions.register({
        focusInput: () => latest.current.focusInput(),
        newConversation: () => latest.current.newConversation(),
      }),
    [actions],
  );
}
