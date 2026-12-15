"use client";

import { type CSSProperties, useEffect, useSyncExternalStore } from "react";

const backgrounds = [
  { value: "tech", label: "电路" },
  { value: "mesh", label: "网格" },
] as const;

type SidebarBackground = (typeof backgrounds)[number]["value"];
type PaletteMode = "default" | "custom";
type PaletteColors = Readonly<{ base: string; glow: string; line: string }>;
type Palette = Readonly<{ mode: PaletteMode; colors: PaletteColors }>;
type Settings = Readonly<{
  background: SidebarBackground;
  transparency: number;
  gradient: number;
  palettes: Readonly<Record<SidebarBackground, Palette>>;
}>;

const defaultColors = {
  tech: { base: "#0B1526", glow: "#1C619E", line: "#74B4E5" },
  mesh: { base: "#171127", glow: "#7840A2", line: "#AD89F4" },
} as const satisfies Record<SidebarBackground, PaletteColors>;
const defaults: Settings = {
  background: "tech",
  transparency: 14,
  gradient: 45,
  palettes: {
    tech: { mode: "default", colors: defaultColors.tech },
    mesh: { mode: "default", colors: defaultColors.mesh },
  },
};
const modeChoices = [
  { mode: "default", label: "默认配色" },
  { mode: "custom", label: "自定义配色" },
] as const;
const colorControls = [
  { field: "base", label: "底色" },
  { field: "glow", label: "渐变色" },
  { field: "line", label: "线条色" },
] as const;
const paletteVariables = {
  base: "--edgerunner-sidebar-base-color",
  glow: "--edgerunner-sidebar-glow-color",
  line: "--edgerunner-sidebar-grid-color",
} as const;
const key = "edgerunner_sidebar_appearance_v1";
const change = "edgerunner:sidebar-appearance-change";

function subscribe(onChange: () => void) {
  function onStorage(event: StorageEvent) {
    if (event.key === key || event.key === null) onChange();
  }
  window.addEventListener("storage", onStorage);
  window.addEventListener(change, onChange);
  return () => {
    window.removeEventListener("storage", onStorage);
    window.removeEventListener(change, onChange);
  };
}

function read() {
  return window.localStorage.getItem(key);
}

function readServer() {
  return null;
}

function toPercent(input: string | undefined, baseline: number) {
  return /^(?:[0-9]|[1-9][0-9]|100)$/.test(input ?? "") ? Number(input) : baseline;
}

function normalizeColor(input: string | undefined, baseline: string) {
  return input && /^#[0-9a-f]{6}$/i.test(input) ? input.toUpperCase() : baseline;
}

function readPalette(tokens: string[], baseline: PaletteColors): Palette {
  const [mode, base, glow, line] = tokens;
  return {
    mode: mode === "custom" ? "custom" : "default",
    colors: {
      base: normalizeColor(base, baseline.base),
      glow: normalizeColor(glow, baseline.glow),
      line: normalizeColor(line, baseline.line),
    },
  };
}

function parse(stored: string | null): Settings {
  if (stored === null) return defaults;
  const [value, transparency, gradient, ...palette] = stored.split("|");
  return {
    background: value === "mesh" ? "mesh" : "tech",
    transparency: toPercent(transparency, defaults.transparency),
    gradient: toPercent(gradient, defaults.gradient),
    palettes: {
      tech: readPalette(palette.slice(0, 4), defaultColors.tech),
      mesh: readPalette(palette.slice(4, 8), defaultColors.mesh),
    },
  };
}

function useSidebarSettings() {
  return parse(useSyncExternalStore(subscribe, read, readServer));
}

function save({ background, transparency, gradient, palettes }: Settings) {
  const palette = backgrounds.flatMap(({ value }) => {
    const { mode, colors } = palettes[value];
    return [mode, colors.base, colors.glow, colors.line];
  });
  window.localStorage.setItem(key, [background, transparency, gradient, ...palette].join("|"));
  window.dispatchEvent(new Event(change));
}

function write(update: Partial<Settings>) {
  save({ ...parse(read()), ...update });
}

function updatePalette(background: SidebarBackground, update: Partial<Palette>) {
  const settings = parse(read());
  const current = settings.palettes[background];
  save({ ...settings, palettes: { ...settings.palettes, [background]: { ...current, ...update } } });
}

function updateColor(background: SidebarBackground, field: keyof PaletteColors, value: string) {
  const { colors } = parse(read()).palettes[background];
  updatePalette(background, { colors: { ...colors, [field]: normalizeColor(value, colors[field]) } });
}

function reset() {
  window.localStorage.removeItem(key);
  window.dispatchEvent(new Event(change));
}

export function SidebarAppearanceEffects() {
  const { background, transparency, gradient, palettes } = useSidebarSettings();
  const { mode, colors: { base, glow, line } } = palettes[background];

  useEffect(() => {
    const html = document.documentElement;
    html.dataset.sidebarWallpaper = background;
    html.style.setProperty("--edgerunner-sidebar-opacity", `${100 - transparency}%`);
    html.style.setProperty("--edgerunner-sidebar-gradient-strength", String(gradient / 100));
    if (mode === "custom") {
      html.style.setProperty(paletteVariables.base, base);
      html.style.setProperty(paletteVariables.glow, glow);
      html.style.setProperty(paletteVariables.line, line);
    } else {
      for (const variable of Object.values(paletteVariables)) html.style.removeProperty(variable);
    }
  }, [background, transparency, gradient, mode, base, glow, line]);

  useEffect(() => {
    const stored = read();
    if (stored?.split("|", 1)[0] === "mirror") save(parse(stored));
    window.addEventListener("artex:reset-background", reset);
    return () => window.removeEventListener("artex:reset-background", reset);
  }, []);

  return null;
}

export function SidebarBackgroundControls() {
  const settings = useSidebarSettings();
  const { background, palettes } = settings;
  const palette = palettes[background];

  return (
    <section className="artex-background-settings" data-art-sidebar-controls>
      <div className="artex-background-settings__row">
        <h3>侧栏背景</h3>
        <button type="button" className="underline-offset-2 hover:underline" data-art-sidebar-reset onClick={reset}>
          重置侧栏背景
        </button>
      </div>
      <div className="artex-background-settings__presets" role="group" aria-label="侧栏背景图案">
        {backgrounds.map(({ value, label }) => {
          const variant = palettes[value];
          const { base, glow, line } = variant.colors;
          const style = { [paletteVariables.base]: base, [paletteVariables.glow]: glow, [paletteVariables.line]: line } as CSSProperties;
          return (
            <button
              type="button"
              data-art-sidebar-preset={value}
              aria-pressed={background === value}
              key={value}
              onClick={() => write({ background: value })}
            >
              <span aria-hidden="true" data-sidebar-pattern-preview={value} style={variant.mode === "custom" ? style : undefined} />
              {label}
            </button>
          );
        })}
      </div>
      <div className="artex-sidebar-palette__modes" role="group" aria-label="侧栏配色">
        {modeChoices.map(({ mode, label }) => (
          <button
            type="button"
            key={mode}
            data-art-sidebar-palette-mode={mode}
            aria-pressed={palette.mode === mode}
            onClick={() => updatePalette(background, { mode })}
          >
            {label}
          </button>
        ))}
      </div>
      {palette.mode === "custom" && (
        <div className="artex-sidebar-palette__colors" role="group" aria-label="自定义侧栏颜色">
          {colorControls.map(({ field, label }) => (
            <label key={field}>
              {label}
              <input
                type="color"
                data-art-sidebar-color={field}
                value={palette.colors[field]}
                onChange={(event) => updateColor(background, field, event.target.value)}
              />
            </label>
          ))}
        </div>
      )}
      <label className="artex-background-settings__range">
        <span>侧栏透明度 <span aria-hidden="true">{settings.transparency}%</span></span>
        <input type="range" min="0" max="100" value={settings.transparency} data-art-sidebar-opacity
          onChange={(event) => write({ transparency: event.target.valueAsNumber })} />
      </label>
      <label className="artex-background-settings__range">
        <span>侧栏渐变强度 <span aria-hidden="true">{settings.gradient}%</span></span>
        <input type="range" min="0" max="100" value={settings.gradient} data-art-sidebar-gradient
          onChange={(event) => write({ gradient: event.target.valueAsNumber })} />
      </label>
    </section>
  );
}
