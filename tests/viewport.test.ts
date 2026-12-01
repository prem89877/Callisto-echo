import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { KEYBOARD_MIN_SHRINK_PX, trackViewport, type ViewportSample } from "../lib/viewport.ts";

const phone: ViewportSample = { width: 390, height: 780, offsetTop: 0, scale: 1, coarsePointer: true };

describe("trackViewport", () => {
  it("reports no keyboard on first sight", () => {
    const result = trackViewport(null, phone);
    assert.equal(result.keyboardOpen, false);
    assert.deepEqual(result.tracker, { width: 390, baselineHeight: 780 });
  });

  it("detects a keyboard when the visible height shrinks a lot", () => {
    const first = trackViewport(null, phone);
    const open = trackViewport(first.tracker, { ...phone, height: 480, offsetTop: 12.4 });
    assert.equal(open.keyboardOpen, true);
    assert.equal(open.height, 480);
    assert.equal(open.offsetTop, 12);
  });

  it("detects the keyboard closing again", () => {
    const first = trackViewport(null, phone);
    const open = trackViewport(first.tracker, { ...phone, height: 480 });
    const closed = trackViewport(open.tracker, phone);
    assert.equal(closed.keyboardOpen, false);
  });

  it("ignores small changes such as a collapsing address bar", () => {
    const first = trackViewport(null, phone);
    const shrunk = trackViewport(first.tracker, { ...phone, height: 780 - (KEYBOARD_MIN_SHRINK_PX - 1) });
    assert.equal(shrunk.keyboardOpen, false);
  });

  it("never reports a keyboard for mouse devices", () => {
    const first = trackViewport(null, { ...phone, coarsePointer: false });
    const small = trackViewport(first.tracker, { ...phone, coarsePointer: false, height: 400 });
    assert.equal(small.keyboardOpen, false);
  });

  it("leaves a pinch-zoomed page alone", () => {
    const first = trackViewport(null, phone);
    const zoomed = trackViewport(first.tracker, { ...phone, height: 390, scale: 2 });
    assert.equal(zoomed.keyboardOpen, false);
  });

  it("resets the baseline on rotation", () => {
    const first = trackViewport(null, phone);
    const landscape = trackViewport(first.tracker, { ...phone, width: 844, height: 340 });
    assert.equal(landscape.keyboardOpen, false);
    assert.deepEqual(landscape.tracker, { width: 844, baselineHeight: 340 });
  });

  it("never reports a negative offset", () => {
    const result = trackViewport(null, { ...phone, offsetTop: -5 });
    assert.equal(result.offsetTop, 0);
  });
});
