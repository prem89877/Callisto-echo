import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createWorkspaceActions } from "../lib/workspace-actions.ts";

describe("workspace actions", () => {
  it("does nothing and returns false with no workspace mounted", () => {
    const actions = createWorkspaceActions();
    assert.equal(actions.focusInput(), false);
    assert.equal(actions.newConversation(), false);
  });

  it("calls the registered handlers", () => {
    const actions = createWorkspaceActions();
    const calls: string[] = [];
    actions.register({ focusInput: () => calls.push("focus"), newConversation: () => calls.push("new") });
    assert.ok(actions.focusInput());
    assert.ok(actions.newConversation());
    assert.deepEqual(calls, ["focus", "new"]);
  });

  it("unregisters, and an old unregister cannot remove a newer workspace", () => {
    const actions = createWorkspaceActions();
    const calls: string[] = [];
    const first = actions.register({ focusInput: () => calls.push("a"), newConversation: () => {} });
    actions.register({ focusInput: () => calls.push("b"), newConversation: () => {} });
    first();
    actions.focusInput();
    assert.deepEqual(calls, ["b"]);
  });
});
