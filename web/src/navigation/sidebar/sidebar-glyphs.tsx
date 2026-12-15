import { forwardRef } from "react";

import type { LucideIcon, LucideProps } from "lucide-react";

function glyph(name: string, outline: string, accent: string): LucideIcon {
  const Icon = forwardRef<SVGSVGElement, LucideProps>(
    ({ absoluteStrokeWidth, className, size = 24, strokeWidth = 1.65, ...props }, ref) => (
      <svg
        ref={ref}
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth={absoluteStrokeWidth && Number(size) ? (24 * Number(strokeWidth)) / Number(size) : strokeWidth}
        strokeLinecap="square"
        strokeLinejoin="bevel"
        {...props}
        className={className ? `sidebar-glyph ${className}` : "sidebar-glyph"}
        data-nav-glyph={name}
        aria-hidden="true"
        focusable="false"
      >
        <path d={outline} />
        <path data-nav-accent stroke="var(--sidebar-glyph-accent, var(--primary, currentColor))" d={accent} />
      </svg>
    ),
  );
  Icon.displayName = `SidebarGlyph(${name})`;
  return Icon;
}

export const sidebarGlyphs = {
  dashboard: glyph("dashboard", "M3 7l3-3h15v13l-3 3H3zM3 9h18M10 9v11", "M13.5 16l2-3 2 1 1.5-2M6 6.5h2"),
  chat: glyph("chat", "M3 7l3-3h15v11l-3 3h-7l-5 3v-3H3z", "M7 9h10M7 13h6"),
  tasks: glyph("tasks", "M3 8V5h5m8 0h5v3m0 8v3h-5m-8 0H3v-3M12 2.5v4m0 11v4M2 12h4m12 0h4", "M8.5 12l2.5 2.5 4.5-5"),
  findings: glyph("findings", "M8 3.5h5l4.5 4.5v5L13 17.5H8L3.5 13V8zM15.5 15.5l5.5 5.5", "M7.5 9h6m-6 3h3.5"),
  traffic: glyph("traffic", "M2.5 14h4l3-6 3.9 9 3-5h5.1M3 6h4m10 13h4", "M16.5 8h4l-1.5-1.5m-15.5 11h4l-1.5 1.5"),
  commands: glyph("commands", "M3 7l3-3h15v13l-3 3H3zM3 8h18", "M7 11l3 3-3 3m6 0h4"),
  cyberspace: glyph(
    "cyberspace",
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3.5 12h17M12 3c3 2.7 4.5 5.7 4.5 9s-1.5 6.3-4.5 9c-3-2.7-4.5-5.7-4.5-9s1.5-6.3 4.5-9z",
    "M8 8l2.5 1.5m3 5L16 16M7 16l2-2m6-4 2-2",
  ),
  llmRecords: glyph("llm-records", "M5 5h14l3 3v8l-3 3H5l-3-3V8zM5.5 10v4m13-4v4", "M12 8.5l3.5 3.5-3.5 3.5L8.5 12z"),
  assets: glyph("assets", "M9 3.5h6v5H9zM3 15.5h6v5H3zM15 15.5h6v5h-6zM12 8.5v4m-6 3v-3h12v3", "M11 6h2M5 18h2m10 0h2"),
  sync: glyph("sync", "M4 10V7l3-3h11l3 3m-5.5 0H21V2.5M20 14v3l-3 3H6l-3-3m5.5 0H3v4.5", "M8.5 12h7"),
  workspace: glyph("workspace", "M3 7l2-2h6l2 3h8v10l-2 2H3zM3 11h18", "M8 15h4m2 0h3"),
  llm: glyph(
    "llm",
    "M7 5h10l2 2v10l-2 2H7l-2-2V7zM9 2.5v2.5m6-2.5V5m-6 14v2.5m6-2.5v2.5M2.5 9H5m-2.5 6H5m14-6h2.5m-2.5 6h2.5",
    "M8.5 15l2.5-6h2l2.5 6M10 13h4",
  ),
  agents: glyph("agents", "M4 9l3-3h10l3 3v8l-3 3H7l-3-3zM12 6V3m-9 8h1m16 0h1M8.5 16h7", "M8 11h2m4 0h2"),
  mcp: glyph("mcp", "M3 8h6l3 3v2l-3 3H3m18-8h-6l-3 3v2l3 3h6M3 6v12m18-12v12", "M7 10v4m10-4v4"),
  skills: glyph("skills", "M12 3l2.3 6.7L21 12l-6.7 2.3L12 21l-2.3-6.7L3 12l6.7-2.3z", "M18 3v4m-2-2h4M5 17v4m-2-2h4"),
  tools: glyph("tools", "M15 3.5l-2 2v4l-7.5 7.5v2l2 2h2L17 13.5h3.5l1.5-2-2-2h-4v-4z", "M8.5 17.5l1 1m8.5-8 1.5.5"),
  notify: glyph("notify", "M7 8l3-3h4l3 3v6l2 3H5l2-3zM10 20h4", "M3.5 6.5v4m17-4v4M12 2.5v2"),
  intercept: glyph("intercept", "M12 3l8 3v7l-3 4-5 4-5-4-3-4V6zM7.5 9h9m-9 5.5h9", "M12 7.5v8.5"),
  assetIntercept: glyph("asset-intercept", "M8 3.5h8l4.5 4.5v8L16 20.5H8L3.5 16V8z", "M7 7l10 10m-8-5h6"),
  approvals: glyph("approvals", "M8 5.5H5v15h12l2-2v-13h-3M8 3h8v5H8z", "M8.5 13.5l2.5 2.5 4.5-5"),
  logs: glyph("logs", "M5 3.5h10l4 4v11l-2 2H5zM15 3.5v5h4m-8 4h4m-4 4h4", "M8 12.5h.3M8 16.5h.3"),
  settings: glyph("settings", "M3 6h5m4 0h9M3 12h11m4 0h3M3 18h3m4 0h11", "M8 4h4v4H8zm6 6h4v4h-4zm-8 6h4v4H6z"),
};
