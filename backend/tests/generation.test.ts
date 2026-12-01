import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { GENERATION_STATUS_LABELS, isActiveStatus, isBusyState, stateFromMessages } from "../lib/generation.ts";
import type { ChatMessage } from "../types/index.ts";

const user: ChatMessage = { id: "u1", role: "user", content: "hi", createdAt: "2026-01-01T00:00:00Z" };
const assistant = (status?: ChatMessage["status"]): ChatMessage => ({
  id: "a1",
  role: "assistant",
  content: "",
  createdAt: "2026-01-01T00:00:00Z",
  status,
});

describe("generation state helpers", () => {
  it("treats thinking, generating and streaming as active", () => {
    for (const status of ["thinking", "generating", "streaming"] as const) {
      assert.equal(isActiveStatus(status), true, status);
      assert.equal(isBusyState(status), true, status);
    }
  });

  it("does not treat finished or missing states as active", () => {
    for (const status of ["complete", "stopped", "error", undefined] as const) {
      assert.equal(isActiveStatus(status), false, String(status));
    }
    for (const state of ["idle", "completed", "error", "stopped"] as const) {
      assert.equal(isBusyState(state), false, state);
    }
  });

  it("derives the conversation state from the last message", () => {
    assert.equal(stateFromMessages([]), "idle");
    assert.equal(stateFromMessages([user]), "idle");
    assert.equal(stateFromMessages([user, assistant()]), "idle");
    assert.equal(stateFromMessages([user, assistant("complete")]), "idle");
    assert.equal(stateFromMessages([user, assistant("thinking")]), "thinking");
    assert.equal(stateFromMessages([user, assistant("streaming")]), "streaming");
    assert.equal(stateFromMessages([user, assistant("stopped")]), "stopped");
    assert.equal(stateFromMessages([user, assistant("error")]), "error");
  });

  it("provides clear labels for all seven generation states", () => {
    for (const state of ["idle", "thinking", "generating", "streaming", "completed", "error", "stopped"] as const) {
      assert.ok(GENERATION_STATUS_LABELS[state].length > 0, state);
    }
  });
});
