import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  clearToasts,
  DEFAULT_TOAST_DURATION_MS,
  dismissToast,
  enqueueToast,
  getVisibleToasts,
  MAX_VISIBLE_TOASTS,
  type ToastItem,
} from "../lib/toast.ts";

describe("toast queue logic", () => {
  it("enqueues a toast with variant defaults and trims message whitespace", () => {
    const { queue, added } = enqueueToast([], { message: "  Copied to clipboard  ", variant: "success" }, 1000, () => "t1");
    assert.ok(added);
    assert.equal(queue.length, 1);
    assert.deepEqual(added, {
      id: "t1",
      message: "Copied to clipboard",
      variant: "success",
      durationMs: DEFAULT_TOAST_DURATION_MS.success,
      dedupeKey: undefined,
      createdAt: 1000,
    });
  });

  it("ignores empty or whitespace-only messages", () => {
    const initial: ToastItem[] = [];
    const { queue, added } = enqueueToast(initial, { message: "   " }, 1000);
    assert.equal(added, null);
    assert.equal(queue.length, 0);
  });

  it("de-duplicates by dedupeKey and refreshes timestamp", () => {
    const first = enqueueToast([], { message: "Copied", variant: "success", dedupeKey: "copy" }, 1000, () => "t1").queue;
    const second = enqueueToast(
      first,
      { message: "Could not copy", variant: "error", dedupeKey: "copy" },
      2500,
      () => "t2",
    );

    assert.equal(second.queue.length, 1);
    assert.equal(second.queue[0].id, "t1");
    assert.equal(second.queue[0].message, "Could not copy");
    assert.equal(second.queue[0].variant, "error");
    assert.equal(second.queue[0].createdAt, 2500);
  });

  it("de-duplicates identical message and variant when no dedupeKey is given", () => {
    const first = enqueueToast([], { message: "Response stopped", variant: "info" }, 1000, () => "t1").queue;
    const second = enqueueToast(first, { message: "Response stopped", variant: "info" }, 2000, () => "t2");
    assert.equal(second.queue.length, 1);
    assert.equal(second.queue[0].createdAt, 2000);
  });

  it("caps visible toasts to MAX_VISIBLE_TOASTS, keeping the newest", () => {
    let queue: ToastItem[] = [];
    for (let i = 1; i <= MAX_VISIBLE_TOASTS + 2; i += 1) {
      queue = enqueueToast(queue, { message: `Toast ${i}` }, i * 100, () => `t${i}`).queue;
    }

    assert.equal(queue.length, MAX_VISIBLE_TOASTS);
    assert.deepEqual(
      getVisibleToasts(queue).map((item) => item.id),
      ["t3", "t4", "t5"],
    );
  });

  it("dismisses by id and clears all toasts", () => {
    const q1 = enqueueToast([], { message: "One" }, 100, () => "t1").queue;
    const q2 = enqueueToast(q1, { message: "Two" }, 200, () => "t2").queue;

    const afterDismiss = dismissToast(q2, "t1");
    assert.deepEqual(
      afterDismiss.map((item) => item.id),
      ["t2"],
    );
    assert.deepEqual(clearToasts(), []);
  });
});
