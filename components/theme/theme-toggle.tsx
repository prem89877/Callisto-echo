"use client";

import { Monitor, Moon, Sun } from "lucide-react";
import { SegmentedControl, type SegmentedOption } from "@/components/ui/segmented-control";
import { useTheme } from "@/hooks/use-theme";
import type { Theme } from "@/lib/theme";

const options: readonly SegmentedOption<Theme>[] = [
  { value: "light", label: "Light theme", icon: Sun },
  { value: "system", label: "System theme", icon: Monitor },
  { value: "dark", label: "Dark theme", icon: Moon },
];

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();

  return <SegmentedControl options={options} value={theme} onChange={setTheme} ariaLabel="Theme" iconOnly />;
}
