"use client";

import { Settings } from "lucide-react";

import { BackgroundControls } from "@/components/background-controls";
import { SidebarBackgroundControls } from "@/components/sidebar-background-controls";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { type FontKey, fontOptions } from "@/lib/fonts/registry";
import type { ContentLayout, NavbarStyle, SidebarCollapsible, SidebarVariant } from "@/lib/preferences/layout";
import {
  applyContentLayout,
  applyFont,
  applyNavbarStyle,
  applySidebarCollapsible,
  applySidebarVariant,
} from "@/lib/preferences/layout-utils";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import {
  THEME_MODE_OPTIONS,
  THEME_PRESET_LABELS,
  THEME_PRESET_OPTIONS,
  type ThemeMode,
  type ThemePreset,
} from "@/lib/preferences/theme";
import { applyThemePreset } from "@/lib/preferences/theme-utils";
import { defaultProfile, readProfile, saveProfilePreset } from "@/lib/preview-profiles";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

export function LayoutControls() {
  const themeMode = usePreferencesStore((s) => s.themeMode);
  const resolvedThemeMode = usePreferencesStore((s) => s.resolvedThemeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const themePreset = usePreferencesStore((s) => s.themePreset);
  const setThemePreset = usePreferencesStore((s) => s.setThemePreset);
  const contentLayout = usePreferencesStore((s) => s.contentLayout);
  const setContentLayout = usePreferencesStore((s) => s.setContentLayout);
  const navbarStyle = usePreferencesStore((s) => s.navbarStyle);
  const setNavbarStyle = usePreferencesStore((s) => s.setNavbarStyle);
  const variant = usePreferencesStore((s) => s.sidebarVariant);
  const setSidebarVariant = usePreferencesStore((s) => s.setSidebarVariant);
  const collapsible = usePreferencesStore((s) => s.sidebarCollapsible);
  const setSidebarCollapsible = usePreferencesStore((s) => s.setSidebarCollapsible);
  const font = usePreferencesStore((s) => s.font);
  const setFont = usePreferencesStore((s) => s.setFont);

  const onThemePresetChange = (preset: ThemePreset) => {
    applyThemePreset(preset);
    setThemePreset(preset);
    saveProfilePreset(preset);
  };

  const onThemeModeChange = (mode: ThemeMode | "") => {
    if (!mode) return;
    setThemeMode(mode);
    void persistPreference("theme_mode", mode);
  };

  const onContentLayoutChange = (layout: ContentLayout | "") => {
    if (!layout) return;
    applyContentLayout(layout);
    setContentLayout(layout);
    void persistPreference("content_layout", layout);
  };

  const onNavbarStyleChange = (style: NavbarStyle | "") => {
    if (!style) return;
    applyNavbarStyle(style);
    setNavbarStyle(style);
    void persistPreference("navbar_style", style);
  };

  const onSidebarStyleChange = (value: SidebarVariant | "") => {
    if (!value) return;
    setSidebarVariant(value);
    applySidebarVariant(value);
    void persistPreference("sidebar_variant", value);
  };

  const onSidebarCollapseModeChange = (value: SidebarCollapsible | "") => {
    if (!value) return;
    setSidebarCollapsible(value);
    applySidebarCollapsible(value);
    void persistPreference("sidebar_collapsible", value);
  };

  const onFontChange = (value: FontKey | "") => {
    if (!value) return;
    applyFont(value);
    setFont(value);
    void persistPreference("font", value);
  };

  const handleRestore = () => {
    const profile = readProfile() ?? defaultProfile;
    onThemePresetChange(profile.preset);
    onThemeModeChange(PREFERENCE_DEFAULTS.theme_mode);
    onContentLayoutChange(PREFERENCE_DEFAULTS.content_layout);
    onNavbarStyleChange(PREFERENCE_DEFAULTS.navbar_style);
    onSidebarStyleChange(PREFERENCE_DEFAULTS.sidebar_variant);
    onSidebarCollapseModeChange(PREFERENCE_DEFAULTS.sidebar_collapsible);
    onFontChange(PREFERENCE_DEFAULTS.font);
    window.dispatchEvent(new Event("artex:reset-background"));
  };

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button size="icon" aria-label="界面偏好" title="界面偏好">
          <Settings />
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        aria-labelledby="layout-controls-title"
        className="max-h-[min(78dvh,760px,var(--radix-popover-content-available-height))] w-[340px] max-w-[calc(100vw-1rem)] overflow-y-auto"
      >
        <div className="flex flex-col gap-5">
          <h2 id="layout-controls-title" className="font-medium text-sm leading-none">界面偏好</h2>
          <div className="space-y-3 **:data-[slot=toggle-group]:w-full **:data-[slot=toggle-group-item]:flex-1 **:data-[slot=toggle-group-item]:text-xs">
            <div className="space-y-1">
              <Label htmlFor="layout-theme-preset" className="font-medium text-xs">主题配色</Label>
              <Select value={themePreset} onValueChange={onThemePresetChange}>
                <SelectTrigger id="layout-theme-preset" size="sm" className="w-full text-xs">
                  <SelectValue placeholder="选择主题配色" />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {THEME_PRESET_OPTIONS.map((preset) => {
                      const colors = "swatches" in preset ? preset.swatches : [preset.primary[resolvedThemeMode ?? "light"]];
                      return (
                        <SelectItem key={preset.value} className="text-xs" value={preset.value}>
                          <span aria-hidden="true" className="flex items-center gap-0.5">
                            {colors.map((color) => (
                              <span key={color} className="size-2.5 rounded-full" style={{ backgroundColor: color }} />
                            ))}
                          </span>
                          {THEME_PRESET_LABELS[preset.value] ?? preset.label}
                        </SelectItem>
                      );
                    })}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1">
              <Label htmlFor="layout-font" className="font-medium text-xs">界面字体</Label>
              <Select value={font} onValueChange={onFontChange}>
                <SelectTrigger id="layout-font" size="sm" className="w-full text-xs">
                  <SelectValue placeholder="选择字体" />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {fontOptions.map((font) => (
                      <SelectItem key={font.key} className="text-xs" value={font.key}>
                        {font.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1">
              <Label id="layout-theme-mode-label" className="font-medium text-xs">主题模式</Label>
              <ToggleGroup
                aria-labelledby="layout-theme-mode-label"
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={themeMode}
                onValueChange={onThemeModeChange}
              >
                {THEME_MODE_OPTIONS.map(({ value, label }) => (
                  <ToggleGroupItem key={value} value={value}>
                    {label}
                  </ToggleGroupItem>
                ))}
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <Label id="layout-content-label" className="font-medium text-xs">页面布局</Label>
              <ToggleGroup
                aria-labelledby="layout-content-label"
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={contentLayout}
                onValueChange={onContentLayoutChange}
              >
                <ToggleGroupItem value="centered">
                  居中
                </ToggleGroupItem>
                <ToggleGroupItem value="full-width">
                  全宽
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <Label id="layout-navbar-label" className="font-medium text-xs">顶栏位置</Label>
              <ToggleGroup
                aria-labelledby="layout-navbar-label"
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={navbarStyle}
                onValueChange={onNavbarStyleChange}
              >
                <ToggleGroupItem value="sticky">
                  固定顶部
                </ToggleGroupItem>
                <ToggleGroupItem value="scroll">
                  随页滚动
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <Label id="layout-sidebar-label" className="font-medium text-xs">侧栏样式</Label>
              <ToggleGroup
                aria-labelledby="layout-sidebar-label"
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={variant}
                onValueChange={onSidebarStyleChange}
              >
                <ToggleGroupItem value="inset">
                  内嵌
                </ToggleGroupItem>
                <ToggleGroupItem value="sidebar">
                  标准
                </ToggleGroupItem>
                <ToggleGroupItem value="floating">
                  悬浮
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <div className="space-y-1">
              <Label id="layout-collapse-label" className="font-medium text-xs">侧栏收起方式</Label>
              <ToggleGroup
                aria-labelledby="layout-collapse-label"
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={collapsible}
                onValueChange={onSidebarCollapseModeChange}
              >
                <ToggleGroupItem value="icon">
                  保留图标
                </ToggleGroupItem>
                <ToggleGroupItem value="offcanvas">
                  完全隐藏
                </ToggleGroupItem>
              </ToggleGroup>
            </div>

            <SidebarBackgroundControls />
            <BackgroundControls />

            <Button type="button" size="sm" variant="outline" className="w-full text-xs" onClick={handleRestore}>
              恢复默认设置
            </Button>
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}
