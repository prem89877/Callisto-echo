import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { closeTopmostOverlay, hasOpenModal, hasOpenOverlay, registerOverlay } from "../lib/overlay-stack.ts";

describe("overlay stack", () => {
  it("reports nothing open when empty and closes nothing", () => {
    assert.equal(hasOpenOverlay(), false);
    assert.equal(hasOpenModal(), false);
    assert.equal(closeTopmostOverlay(), false);
  });

  it("closes only the most recently opened overlay", () => {
    const closed: string[] = [];
    const removePanel = registerOverlay(() => closed.push("panel"));
    const removeModal = registerOverlay(() => closed.push("modal"), { modal: true });

    assert.ok(hasOpenOverlay());
    assert.ok(hasOpenModal());
    assert.ok(closeTopmostOverlay());
    assert.deepEqual(closed, ["modal"]);

    removeModal();
    assert.ok(!hasOpenModal());
    assert.ok(closeTopmostOverlay());
    assert.deepEqual(closed, ["modal", "panel"]);
    removePanel();
    assert.ok(!hasOpenOverlay());
  });

  it("removing an overlay twice is harmless and keeps the others", () => {
    const remove = registerOverlay(() => {});
    const removeOther = registerOverlay(() => {});
    remove();
    remove();
    assert.ok(hasOpenOverlay());
    removeOther();
    assert.ok(!hasOpenOverlay());
  });
});
