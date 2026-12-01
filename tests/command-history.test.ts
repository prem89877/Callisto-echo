import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_HISTORY, pushCommand, recallNext, recallPrevious } from "../lib/command-history.ts";

describe("pushCommand", () => {
  it("trims, skips blanks and immediate repeats", () => {
    let history: string[] = [];
    history = pushCommand(history, "  hello  ");
    history = pushCommand(history, "   ");
    history = pushCommand(history, "hello");
    assert.deepEqual(history, ["hello"]);
    history = pushCommand(history, "bye");
    history = pushCommand(history, "hello");
    assert.deepEqual(history, ["hello", "bye", "hello"]);
  });

  it("keeps only the newest entries", () => {
    let history: string[] = [];
    for (let i = 0; i < MAX_HISTORY + 5; i += 1) history = pushCommand(history, `cmd ${i}`);
    assert.equal(history.length, MAX_HISTORY);
    assert.equal(history[history.length - 1], `cmd ${MAX_HISTORY + 4}`);
  });
});

describe("recall", () => {
  const history = ["one", "two", "three"];

  it("Up on an empty input restores the newest command", () => {
    const result = recallPrevious(history, null, "");
    assert.deepEqual(result, { handled: true, recall: { index: 2, value: "three" }, value: "three" });
  });

  it("Up does nothing when the user has typed something or there is no history", () => {
    assert.equal(recallPrevious(history, null, "typing").handled, false);
    assert.equal(recallPrevious([], null, "").handled, false);
  });

  it("Up keeps going back, and stops at the oldest", () => {
    let result = recallPrevious(history, null, "");
    result = recallPrevious(history, result.recall, result.value);
    assert.equal(result.value, "two");
    result = recallPrevious(history, result.recall, result.value);
    result = recallPrevious(history, result.recall, result.value);
    assert.equal(result.value, "one");
    assert.equal(result.handled, true);
  });

  it("Down walks forward and ends on an empty input", () => {
    let result = recallPrevious(history, null, "");
    result = recallPrevious(history, result.recall, result.value);
    result = recallNext(history, result.recall, result.value);
    assert.equal(result.value, "three");
    result = recallNext(history, result.recall, result.value);
    assert.deepEqual(result, { handled: true, recall: null, value: "" });
  });

  it("Down does nothing when not browsing history", () => {
    assert.equal(recallNext(history, null, "abc").handled, false);
  });
});
