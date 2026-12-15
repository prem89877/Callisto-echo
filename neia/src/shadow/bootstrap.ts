/**
 * Main-world attachShadow() hook, installed with Page.addScriptToEvaluateOnNewDocument.
 * The registry lives in a closure and is read only through CDP ([[Scopes]]); nothing is
 * added to window. This is NOT tamper-proof: page code shares the main world, can detect
 * the wrapper and can replace it. CDP inspection stays the primary source.
 */
export const HOOK_MARKER = "neia.hook";

export const BOOTSTRAP_SOURCE = `(() => {
  const proto = typeof Element === "function" ? Element.prototype : null;
  const native = proto && proto.attachShadow;
  const marker = Symbol.for("${HOOK_MARKER}");
  if (typeof native !== "function" || native[marker]) return;
  const apply = Reflect.apply;
  const registry = new WeakMap();
  const get = WeakMap.prototype.get;
  const set = WeakMap.prototype.set;
  const vault = {
    get: (host) => apply(get, registry, [host]),
    // Heuristic for install into an already-loaded page. Chrome may create a frame's JS
    // context only at its first <script>, so parsed nodes alone do not mean "late".
    late: document.readyState !== "loading" && !!(document.body && document.body.firstChild),
    captured: 0,
    failures: 0,
  };
  const wrapper = {
    attachShadow(init) {
      // Native first: its return value and exceptions pass through unchanged.
      const root = apply(native, this, arguments);
      try {
        apply(set, registry, [this, root]);
        vault.captured += 1;
      } catch {
        vault.failures += 1;
      }
      return root;
    },
  }.attachShadow;
  Object.defineProperty(wrapper, marker, { value: true });
  Object.defineProperty(proto, "attachShadow", {
    value: wrapper,
    writable: true,
    enumerable: true,
    configurable: true,
  });
})();`;
