import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { shortcutGroups } from "../config/shortcuts.ts";
import { isApplePlatform } from "../lib/platform.ts";
import {
  ariaKeyShortcut,
  formatShortcut,
  isAssistantInput,
  isEditableTarget,
  keyLabel,
  matchShortcut,
  shouldHandleShortcut,
  spokenShortcut,
  type KeyEventLike,
} from "../lib/shortcuts.ts";

const press = (key: string, mods: Partial<KeyEventLike> = {}): KeyEventLike => ({
  key,
  ctrlKey: false,
  metaKey: false,
  shiftKey: false,
  altKey: false,
  ...mods,
});

describe("matchShortcut", () => {
  it("Ctrl+K focuses the input on Windows/Linux", () => {
    assert.equal(matchShortcut(press("k", { ctrlKey: true }), false), "focus-input");
    assert.equal(matchShortcut(press("K", { ctrlKey: true }), false), "focus-input");
  });

  it("Cmd+K focuses the input on macOS", () => {
    assert.equal(matchShortcut(press("k", { metaKey: true }), true), "focus-input");
  });

  it("Ctrl+Shift+O / Cmd+Shift+O start a new conversation", () => {
    assert.equal(matchShortcut(press("O", { ctrlKey: true, shiftKey: true }), false), "new-conversation");
    assert.equal(matchShortcut(press("O", { metaKey: true, shiftKey: true }), true), "new-conversation");
  });

  it("uses the wrong platform's modifier for nothing", () => {
    assert.equal(matchShortcut(press("k", { metaKey: true }), false), null);
    assert.equal(matchShortcut(press("k", { ctrlKey: true }), true), null);
    assert.equal(matchShortcut(press("o", { ctrlKey: true, metaKey: true, shiftKey: true }), true), null);
  });

  it("ignores plain keys and near-miss combinations", () => {
    assert.equal(matchShortcut(press("k"), false), null);
    assert.equal(matchShortcut(press("o", { ctrlKey: true }), false), null); // Ctrl+O is "open file"
    assert.equal(matchShortcut(press("k", { ctrlKey: true, shiftKey: true }), false), null);
    assert.equal(matchShortcut(press("k", { ctrlKey: true, altKey: true }), false), null);
    assert.equal(matchShortcut(press("n", { ctrlKey: true }), false), null);
    assert.equal(matchShortcut(press("t", { ctrlKey: true }), false), null);
  });
});

describe("target guards", () => {
  const textarea = { tagName: "TEXTAREA", hasAttribute: () => false };
  const assistant = { tagName: "TEXTAREA", hasAttribute: (name: string) => name === "data-assistant-input" };

  it("treats text fields, selects and contenteditable as editable", () => {
    assert.ok(isEditableTarget(textarea));
    assert.ok(isEditableTarget({ tagName: "INPUT", type: "text" }));
    assert.ok(isEditableTarget({ tagName: "INPUT" }));
    assert.ok(isEditableTarget({ tagName: "SELECT" }));
    assert.ok(isEditableTarget({ tagName: "DIV", isContentEditable: true }));
  });

  it("does not treat buttons, checkboxes or null as editable", () => {
    assert.ok(!isEditableTarget({ tagName: "BUTTON" }));
    assert.ok(!isEditableTarget({ tagName: "INPUT", type: "checkbox" }));
    assert.ok(!isEditableTarget({ tagName: "INPUT", type: "radio" }));
    assert.ok(!isEditableTarget(null));
    assert.ok(!isEditableTarget(undefined));
  });

  it("allows shortcuts in the assistant input but not in unrelated fields", () => {
    assert.ok(isAssistantInput(assistant));
    assert.ok(shouldHandleShortcut(assistant));
    assert.ok(!shouldHandleShortcut(textarea));
    assert.ok(!shouldHandleShortcut({ tagName: "INPUT", type: "search" }));
    assert.ok(shouldHandleShortcut({ tagName: "BUTTON" }));
    assert.ok(shouldHandleShortcut(null));
  });
});

describe("platform-aware labels", () => {
  it("detects Apple and non-Apple platforms", () => {
    assert.ok(isApplePlatform("MacIntel"));
    assert.ok(isApplePlatform("iPhone"));
    assert.ok(isApplePlatform("iPad"));
    assert.ok(!isApplePlatform("Win32"));
    assert.ok(!isApplePlatform("Linux x86_64"));
    assert.ok(!isApplePlatform("Linux armv8l"));
    assert.ok(isApplePlatform("", "Mozilla/5.0 (Macintosh; Intel Mac OS X)"));
    assert.ok(!isApplePlatform(undefined, "Mozilla/5.0 (Windows NT 10.0)"));
  });

  it("shows Ctrl on Windows/Linux and Cmd on macOS", () => {
    assert.equal(formatShortcut(["mod", "k"], false), "Ctrl+K");
    assert.equal(formatShortcut(["mod", "k"], true), "Cmd+K");
    assert.equal(formatShortcut(["mod", "shift", "o"], false), "Ctrl+Shift+O");
    assert.equal(formatShortcut(["mod", "shift", "o"], true), "Cmd+Shift+O");
  });

  it("has spoken labels and aria-keyshortcuts values", () => {
    assert.equal(spokenShortcut(["mod", "shift", "o"], false), "Control plus Shift plus O");
    assert.equal(spokenShortcut(["mod", "k"], true), "Command plus K");
    assert.equal(keyLabel("up", false).spoken, "Up arrow");
    assert.equal(ariaKeyShortcut("focus-input", false), "Control+K");
    assert.equal(ariaKeyShortcut("new-conversation", true), "Meta+Shift+O");
  });

  it("every help entry has a label and at least one key, with unique ids", () => {
    const all = shortcutGroups.flatMap((group) => group.shortcuts);
    assert.equal(new Set(all.map((item) => item.id)).size, all.length);
    for (const item of all) {
      assert.ok(item.label.length > 0);
      assert.ok(item.keys.length > 0);
    }
  });
});
