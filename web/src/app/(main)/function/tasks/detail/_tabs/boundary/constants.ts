import type { ProgramAction, ProgramProfile } from "@/lib/types";

export type ScopeMode = NonNullable<ProgramProfile["scope_mode"]>;

export const SCOPE_MODES: { value: ScopeMode; label: string }[] = [
  { value: "inherit", label: "继承任务授权" },
  { value: "open", label: "开放（不限制范围）" },
  { value: "fail_closed", label: "未配置即拒绝" },
];

export const SCOPE_MODE_LABEL = Object.fromEntries(SCOPE_MODES.map((mode) => [mode.value, mode.label])) as Record<
  ScopeMode,
  string
>;

export const ACTIONS: { value: ProgramAction; label: string }[] = [
  { value: "read", label: "读取" },
  { value: "write", label: "写入" },
  { value: "auth", label: "认证" },
  { value: "pivot", label: "跳板" },
  { value: "intrusive", label: "侵入性测试" },
  { value: "script", label: "脚本执行" },
  { value: "mcp", label: "MCP 工具" },
  { value: "persistence", label: "持久化" },
  { value: "exfil", label: "外发数据" },
];

export const CHANNEL_PAGE_SIZE = 100;

export function joinValues(values?: string[]): string {
  return (values ?? []).join("\n");
}
