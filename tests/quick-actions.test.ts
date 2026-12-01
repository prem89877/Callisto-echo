import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { quickActions } from "../config/quick-actions.ts";

const byId = (id: string) => quickActions.find((action) => action.id === id);

describe("quick actions", () => {
  it("has exactly the ten requested shortcuts, in a stable order", () => {
    assert.deepEqual(
      quickActions.map((action) => action.label),
      [
        "Track Return",
        "Search Flights",
        "Add Grocery Items",
        "Check Bills",
        "Check Refund",
        "Search Hotels",
        "Explore Cancellation",
        "Search Trains",
        "Create Bill Reminder",
        "Track Complaint",
      ],
    );
  });

  it("generates the commands given in the brief", () => {
    assert.equal(byId("track-return")?.command, "Mera return status check karo.");
    assert.equal(byId("search-flights")?.command, "Mere liye flights search karo.");
    assert.equal(byId("add-grocery")?.command, "Meri grocery list mein items add karo.");
    assert.equal(byId("check-bills")?.command, "Mere pending bills check karo.");
  });

  it("has unique ids, labels and commands, none empty or padded", () => {
    for (const key of ["id", "label", "command"] as const) {
      const values = quickActions.map((action) => action[key]);
      assert.equal(new Set(values).size, values.length, key);
      for (const value of values) assert.equal(value, value.trim());
      for (const value of values) assert.ok(value.length > 0);
    }
  });

  it("keeps the first view short, with the rest behind More", () => {
    const primary = quickActions.filter((action) => action.primary);
    assert.equal(primary.length, 6);
    assert.ok(quickActions.length > primary.length);
    // Primary actions come first, so hiding the rest never reorders the visible ones.
    assert.deepEqual(quickActions.slice(0, primary.length), primary);
  });

  it("does not name internal agents in labels or commands", () => {
    for (const action of quickActions) assert.ok(!/agent/i.test(action.label + action.command));
  });
});
