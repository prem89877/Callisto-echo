/** Maps CDP accessibility nodes to DOM backend node ids. */
import type { CdpPayload } from "../cdp/connection.ts";
import type { AxStates } from "./ir.ts";

/** Widgets whose value is chosen from a range, not typed by the user. */
const SAFE_VALUE_ROLES = new Set(["slider", "progressbar", "meter", "scrollbar"]);

export interface AxInfo {
  role: string;
  name: string;
  description: string;
  value: string | null;
  hasValue: boolean;
  states: AxStates;
}

export function axInfo(node: CdpPayload): AxInfo {
  const role = String(node.role?.value ?? "");
  const states: AxStates = {};
  for (const { name, value } of node.properties ?? []) {
    const v = value?.value;
    if (name === "checked") states.checked = String(v) as AxStates["checked"];
    else if (name === "disabled" || name === "selected" || name === "expanded"
      || name === "focused" || name === "required" || name === "readonly") {
      states[name as "disabled"] = v === true || v === "true";
    }
  }
  const raw = node.value?.value;
  const hasValue = raw !== undefined && raw !== "";
  return {
    role,
    name: String(node.name?.value ?? "").trim().slice(0, 200),
    description: String(node.description?.value ?? "").trim().slice(0, 200),
    value: hasValue && SAFE_VALUE_ROLES.has(role) ? String(raw).slice(0, 50) : null,
    hasValue,
    states,
  };
}

export function axByBackendId(nodes: CdpPayload[]): Map<number, AxInfo> {
  const map = new Map<number, AxInfo>();
  for (const node of nodes) {
    if (node.ignored || node.backendDOMNodeId === undefined) continue;
    map.set(node.backendDOMNodeId, axInfo(node));
  }
  return map;
}
