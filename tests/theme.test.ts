import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { isTheme, THEME_COLORS } from "../lib/theme.ts";

const css = readFileSync(new URL("../app/globals.css", import.meta.url), "utf8");

function tokens(selector: string): Record<string, string> {
  const block = css.match(new RegExp(`${selector}\\s*\\{([^}]*)\\}`))?.[1] ?? "";
  return Object.fromEntries([...block.matchAll(/--([\w-]+):\s*([^;]+);/g)].map((match) => [match[1], match[2].trim()]));
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((index) => {
    const channel = Number.parseInt(hex.slice(index, index + 2), 16) / 255;
    return channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe("CALLISTO ECHO color tokens", () => {
  it("light mode matches the specification", () => {
    const light = tokens(":root");
    assert.equal(light.background, "#ffffff");
    assert.equal(light.surface, "#f6f8fa");
    assert.equal(light.foreground, "#101828");
    assert.equal(light.muted, "#667085");
    assert.equal(light.accent, "#1a73e8");
    assert.equal(light["accent-secondary"], "#0b57d0");
  });

  it("dark mode matches the specification", () => {
    const dark = tokens("\\.dark");
    assert.equal(dark.background, "#0b0f19");
    assert.equal(dark.surface, "#151b26");
    assert.equal(dark.foreground, "#f0f4f8");
    assert.equal(dark.muted, "#8f9cae");
    assert.equal(dark.accent, "#3b82f6");
    assert.equal(dark["accent-secondary"], "#1d4ed8");
  });

  it("browser UI colors mirror the backgrounds", () => {
    assert.equal(THEME_COLORS.light.toLowerCase(), tokens(":root").background);
    assert.equal(THEME_COLORS.dark.toLowerCase(), tokens("\\.dark").background);
  });

  it("text pairs meet WCAG AA (4.5:1)", () => {
    for (const [name, t] of [
      ["light", { ...tokens(":root") }],
      ["dark", { ...tokens(":root"), ...tokens("\\.dark") }],
    ] as const) {
      assert.ok(contrast(t.foreground, t.background) >= 4.5, `${name} foreground/background`);
      assert.ok(contrast(t.foreground, t.surface) >= 4.5, `${name} foreground/surface`);
      assert.ok(contrast(t.muted, t.background) >= 4.5, `${name} muted/background`);
      assert.ok(contrast(t.muted, t.surface) >= 4.5, `${name} muted/surface`);
      assert.ok(contrast(t["on-accent"], t.accent) >= 4.5, `${name} on-accent/accent`);
      assert.ok(contrast(t["on-accent-secondary"], t["accent-secondary"]) >= 4.5, `${name} on-accent-secondary/accent-secondary`);
    }
  });
});

describe("isTheme", () => {
  it("accepts only the three theme values", () => {
    assert.equal(isTheme("light"), true);
    assert.equal(isTheme("dark"), true);
    assert.equal(isTheme("system"), true);
    assert.equal(isTheme("blue"), false);
    assert.equal(isTheme(null), false);
  });
});
