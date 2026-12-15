/** Evidence validator: the JSON schema plus the honesty rules. Mirrored in backend/app/neia/evidence.py. */
import { readFileSync } from "node:fs";

type Schema = {
  type?: string | string[]; enum?: unknown[]; required?: string[]; properties?: Record<string, Schema>;
  additionalProperties?: boolean; items?: Schema; minimum?: number; maximum?: number; minLength?: number;
};

const SCHEMA: Schema = JSON.parse(
  readFileSync(new URL("../../contracts/test-evidence.schema.json", import.meta.url), "utf8"));

const typeOf = (v: unknown, wanted: string): boolean =>
  wanted === "null" ? v === null
    : wanted === "array" ? Array.isArray(v)
    : wanted === "object" ? typeof v === "object" && v !== null && !Array.isArray(v)
    : wanted === "integer" ? Number.isInteger(v)
    : wanted === "number" ? Number.isFinite(v)
    : typeof v === wanted;

function check(value: unknown, schema: Schema, path: string, errors: string[]): void {
  const types = schema.type === undefined ? [] : [schema.type].flat();
  if (types.length && !types.some((t) => typeOf(value, t))) return void errors.push(`${path}: type`);
  if (schema.enum && !schema.enum.includes(value)) errors.push(`${path}: enum`);
  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) errors.push(`${path}: minimum`);
    if (schema.maximum !== undefined && value > schema.maximum) errors.push(`${path}: maximum`);
  }
  if (typeof value === "string" && value.length < (schema.minLength ?? 0)) errors.push(`${path}: minLength`);
  if (Array.isArray(value) && schema.items) {
    value.forEach((item, i) => check(item, schema.items!, `${path}[${i}]`, errors));
  }
  if (schema.properties && typeOf(value, "object")) {
    const held = value as Record<string, unknown>;
    for (const key of schema.required ?? []) if (!(key in held)) errors.push(`${path}.${key}: required`);
    for (const [key, item] of Object.entries(held)) {
      if (Object.hasOwn(schema.properties, key)) check(item, schema.properties[key], `${path}.${key}`, errors);
      else if (schema.additionalProperties === false) errors.push(`${path}.${key}: additional`);
    }
  }
}

/** Returns every problem; an empty list means the evidence is acceptable. */
export function validateEvidence(evidence: unknown): string[] {
  const errors: string[] = [];
  check(evidence, SCHEMA, "$", errors);
  if (errors.length) return errors;
  (evidence as { tests: Record<string, unknown>[] }).tests.forEach((t, i) => {
    const at = `$.tests[${i}]`;
    if (t.capabilityLevel === "verified" && !(t.status === "PASS" && t.executed === true)) {
      errors.push(`${at}: verified needs an executed PASS`);
    }
    if (t.status === "PASS" && t.executed !== true) errors.push(`${at}: PASS needs an executed run`);
    if (t.status !== "PASS" && !String(t.reason).trim()) errors.push(`${at}: reason required`);
  });
  return errors;
}
