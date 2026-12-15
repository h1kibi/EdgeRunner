import type { LucideIcon } from "lucide-react";

import { sidebarGlyphs } from "./sidebar-glyphs";
import { sidebarTitles } from "./titles";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  keywords?: string[];
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

function link(id: keyof typeof sidebarTitles, alias: string, url: string, icon: LucideIcon): NavMainLinkItem {
  return { id, title: sidebarTitles[id], keywords: [alias, id], url, icon };
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "夜之城",
    items: [
      link("dashboard", "仪表盘", "/dashboard", sidebarGlyphs.dashboard),
      link("chat", "对话", "/chat", sidebarGlyphs.chat),
      link("tasks", "任务", "/function/tasks", sidebarGlyphs.tasks),
      link("findings", "发现", "/function/findings", sidebarGlyphs.findings),
      link("traffic", "流量", "/function/traffic", sidebarGlyphs.traffic),
      link("commands", "工具执行", "/function/commands", sidebarGlyphs.commands),
      link("cyberspace", "空间搜索", "/function/cyberspace", sidebarGlyphs.cyberspace),
      link("llm-records", "LLM 录制", "/function/llm-records", sidebarGlyphs.llmRecords),
      link("assets", "资产", "/function/assets", sidebarGlyphs.assets),
      link("sync", "资产同步", "/function/sync", sidebarGlyphs.sync),
      link("workspace", "工作空间", "/function/workspace", sidebarGlyphs.workspace),
    ],
  },
  {
    id: 2,
    label: "义体系统",
    items: [
      link("llm", "LLM", "/system/llm", sidebarGlyphs.llm),
      link("agents", "Agent", "/system/agents", sidebarGlyphs.agents),
      link("mcp", "MCP", "/system/mcp", sidebarGlyphs.mcp),
      link("skills", "Skill", "/system/skills", sidebarGlyphs.skills),
      link("tools", "工具", "/system/tools", sidebarGlyphs.tools),
      link("notify", "通知推送", "/system/notify", sidebarGlyphs.notify),
      link("intercept", "拦截规则", "/system/intercept", sidebarGlyphs.intercept),
      link("asset-intercept", "资产拦截", "/system/intercept/assets", sidebarGlyphs.assetIntercept),
      link("approvals", "审批记录", "/system/intercept/approvals", sidebarGlyphs.approvals),
      link("logs", "日志", "/system/logs", sidebarGlyphs.logs),
      link("settings", "系统配置", "/system/settings", sidebarGlyphs.settings),
    ],
  },
];
