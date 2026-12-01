/**
 * A tiny registry that lets app-wide code (shortcuts, sidebar) trigger things the workspace owns,
 * without sharing the chat state. The workspace registers its handlers while it is mounted.
 */
export interface WorkspaceHandlers {
  focusInput: () => void;
  newConversation: () => void;
}

export interface WorkspaceActions {
  register: (handlers: WorkspaceHandlers) => () => void;
  /** Both return false when no workspace is mounted. */
  focusInput: () => boolean;
  newConversation: () => boolean;
}

export function createWorkspaceActions(): WorkspaceActions {
  let current: WorkspaceHandlers | null = null;

  return {
    register(handlers) {
      current = handlers;
      return () => {
        if (current === handlers) current = null;
      };
    },
    focusInput() {
      if (!current) return false;
      current.focusInput();
      return true;
    },
    newConversation() {
      if (!current) return false;
      current.newConversation();
      return true;
    },
  };
}
