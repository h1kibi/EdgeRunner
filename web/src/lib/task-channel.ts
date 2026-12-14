import type { TaskChannelKind, TaskChannelState } from "@/lib/types";

export const CHANNEL_KINDS: { value: TaskChannelKind; label: string }[] = [
  { value: "account", label: "账号" },
  { value: "bridge_file", label: "桥接文件" },
  { value: "pivot", label: "跳板" },
  { value: "listener", label: "监听器" },
  { value: "process", label: "进程" },
];

export const CHANNEL_KIND_LABEL = Object.fromEntries(CHANNEL_KINDS.map((item) => [item.value, item.label])) as Record<
  TaskChannelKind,
  string
>;

export const CHANNEL_STATE_LABEL: Record<TaskChannelState, string> = {
  live: "本地会话活动",
  local_closed: "本地会话已关闭",
  pending: "待建立",
  active: "活动",
  verified: "已验证",
  capability_unverified: "能力未验证",
  degraded: "降级",
  expired: "已过期",
  closed: "已关闭",
  cleanup_required: "待清理",
  cleaned: "已清理",
};

export const CHANNEL_STATE_VARIANT: Record<TaskChannelState, "default" | "secondary" | "outline" | "destructive"> = {
  live: "default",
  local_closed: "secondary",
  pending: "outline",
  active: "default",
  verified: "secondary",
  capability_unverified: "outline",
  degraded: "destructive",
  expired: "outline",
  closed: "secondary",
  cleanup_required: "destructive",
  cleaned: "secondary",
};
