export const THEME_MODE_OPTIONS = [
  { label: "浅色", value: "light" },
  { label: "深色", value: "dark" },
  { label: "跟随系统", value: "system" },
] as const;

export const THEME_MODE_VALUES = THEME_MODE_OPTIONS.map((o) => o.value);
export type ThemeMode = (typeof THEME_MODE_VALUES)[number];
export type ResolvedThemeMode = "light" | "dark";

// --- generated:themePresets:start ---

export const THEME_PRESET_OPTIONS = [
  {
    label: "A · 来生",
    value: "nc-afterlife",
    primary: {
      light: "#875000",
      dark: "#fcee0a",
    },
    swatches: ["#fcee0a", "#ffc157", "#ff9339"],
  },
  {
    label: "B · 边缘行者",
    value: "nc-edge",
    primary: {
      light: "#00616b",
      dark: "#fcee0a",
    },
    swatches: ["#fcee0a", "#00e6ed", "#ff435d"],
  },
  {
    label: "C · 月球",
    value: "nc-moon",
    primary: {
      light: "#344e89",
      dark: "#e4edf8",
    },
    swatches: ["#e4edf8", "#b5dbe8", "#d797ca"],
  },
  {
    label: "D · 无悔",
    value: "nc-rebecca",
    primary: {
      light: "#3c6709",
      dark: "#bbff65",
    },
    swatches: ["#bbff65", "#f46db8", "#683298"],
  },
  {
    label: "Default",
    value: "default",
    primary: {
      light: "oklch(0.205 0 0)",
      dark: "oklch(0.922 0 0)",
    },
  },
  {
    label: "霓虹夜城",
    value: "cyberpunk",
    primary: {
      light: "#314600",
      dark: "#f1fa4f",
    },
    swatches: ["#f1fa4f", "#5ee7f4", "#ff657e"],
  },
  {
    label: "Brutalist",
    value: "brutalist",
    primary: {
      light: "oklch(0.6489 0.237 26.9728)",
      dark: "oklch(0.7044 0.1872 23.1858)",
    },
  },
  {
    label: "Soft Pop",
    value: "soft-pop",
    primary: {
      light: "oklch(0.5106 0.2301 276.9656)",
      dark: "oklch(0.6801 0.1583 276.9349)",
    },
  },
  {
    label: "Tangerine",
    value: "tangerine",
    primary: {
      light: "oklch(0.64 0.17 36.44)",
      dark: "oklch(0.64 0.17 36.44)",
    },
  },
] as const;

export const THEME_PRESET_VALUES = THEME_PRESET_OPTIONS.map((p) => p.value);

export type ThemePreset = (typeof THEME_PRESET_OPTIONS)[number]["value"];

// --- generated:themePresets:end ---

export const THEME_PRESET_LABELS: Partial<Record<ThemePreset, string>> = {
  default: "默认",
  cyberpunk: "霓虹夜城",
  brutalist: "粗野主义",
  "soft-pop": "柔彩",
  tangerine: "橘色",
};
