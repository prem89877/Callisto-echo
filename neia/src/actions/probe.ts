/** Small in-page functions run on one resolved element. Field values never leave the page. */
import type { CdpConnection, CdpPayload } from "../cdp/connection.ts";
import type { FieldFacts } from "./policy.ts";
import { ActionFailure } from "./types.ts";

export interface Facts extends FieldFacts {
  connected: boolean;
  visible: boolean;
  disabled: boolean;
  readOnly: boolean;
  editable: boolean;
  checkable: boolean;
  checked: boolean;
}

export const GROUP = "neia-action";

export async function resolveObject(cdp: CdpConnection, sessionId: string, backendNodeId: number) {
  const { object } = await cdp.send(
    "DOM.resolveNode", { backendNodeId, objectGroup: GROUP }, sessionId,
  );
  return object.objectId as string;
}

export async function call(
  cdp: CdpConnection, sessionId: string, objectId: string, fn: string,
  args: unknown[] = [], returnByValue = true,
): Promise<CdpPayload> {
  const { result, exceptionDetails } = await cdp.send("Runtime.callFunctionOn", {
    objectId, functionDeclaration: fn, returnByValue, objectGroup: GROUP,
    arguments: args.map((value) => ({ value })),
  }, sessionId);
  if (exceptionDetails) throw new ActionFailure("cdp_failed", "In-page check threw");
  return returnByValue ? result.value : result.objectId;
}

export const FACTS = `function () {
  const tag = this.localName;
  const type = (this.getAttribute("type") || (tag === "button" ? "submit" : "")).toLowerCase();
  const form = this.form || this.closest("form");
  const textual = tag === "textarea" || (tag === "input"
    && !/^(button|submit|reset|image|checkbox|radio|file|range|color|hidden)$/.test(type));
  const role = this.getAttribute("role") || "";
  return {
    connected: this.isConnected,
    visible: this.checkVisibility({ visibilityProperty: true, opacityProperty: true }),
    disabled: this.matches(":disabled") || !!this.closest('[aria-disabled="true"]'),
    readOnly: !!this.readOnly,
    editable: textual || this.isContentEditable,
    type, autocomplete: this.getAttribute("autocomplete") || "",
    inForm: !!form,
    submits: !!form && ((tag === "button" && type === "submit")
      || (tag === "input" && (type === "submit" || type === "image"))),
    checkable: type === "checkbox" || type === "radio" || /^(checkbox|radio|switch)$/.test(role),
    checked: !!this.checked || this.getAttribute("aria-checked") === "true",
  };
}`;

/** Focuses and, for "replace", selects the current content. False if focus did not land. */
export const FOCUS = `function (replace) {
  this.focus();
  if (this.getRootNode().activeElement !== this) return false;
  if (this.isContentEditable) {
    const range = this.ownerDocument.createRange();
    range.selectNodeContents(this);
    if (!replace) range.collapse(false);
    const selection = this.ownerDocument.defaultView.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  } else if (replace) this.select();
  else { try { this.setSelectionRange(this.value.length, this.value.length); } catch {} }
  return true;
}`;

export const HAS_TEXT = `function (expected, exact) {
  const value = this.isContentEditable ? this.innerText : this.value;
  return exact ? value === expected : value.endsWith(expected);
}`;

export const SELECT = `function (values, apply) {
  if (this.localName !== "select") return "not_select";
  const options = Array.from(this.options);
  const wanted = values.map((v) => options.find((o) => o.value === v || o.label.trim() === v));
  if (wanted.some((o) => !o || o.disabled) || (!this.multiple && wanted.length !== 1)) return "no_option";
  const ok = () => options.every((o) => o.selected === wanted.includes(o));
  if (!apply) return ok() ? "selected" : "not_selected";
  for (const o of options) o.selected = wanted.includes(o);
  this.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  this.dispatchEvent(new Event("change", { bubbles: true }));
  return "applied";
}`;

/** Targeted mutation observer, held only by a remote handle (nothing is put on window). */
export const OBSERVE = `function () {
  const state = { mutations: 0, dialogs: 0 };
  const isDialog = (n) => n.nodeType === 1
    && n.matches('dialog,[role="dialog"],[role="alertdialog"]');
  const count = (records) => {
    for (const r of records) {
      state.mutations += 1;
      for (const n of r.addedNodes) if (isDialog(n)) state.dialogs += 1;
      if (r.attributeName === "open" && isDialog(r.target) && r.target.open) state.dialogs += 1;
    }
  };
  const observer = new MutationObserver(count);
  const options = { subtree: true, childList: true, attributes: true, characterData: true };
  const root = this.getRootNode();
  observer.observe(root, options);
  if (root !== this.ownerDocument) observer.observe(this.ownerDocument, options);
  state.stop = () => { count(observer.takeRecords()); observer.disconnect();
    return { mutations: state.mutations, dialogs: state.dialogs }; };
  return state;
}`;
