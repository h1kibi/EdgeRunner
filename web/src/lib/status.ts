// Centralised status → color/label semantics, reused across the whole app.
// Spec §8.3: 意图 / 覆盖 / 任务 / 严重度 each have a consistent color set.

export type Tone = "neutral" | "blue" | "green" | "amber" | "red" | "rose" | "violet" | "slate";

export const toneClasses: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground border-transparent",
  blue: "bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/20",
  green: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/20",
  amber: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/20",
  red: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/20",
  // rose 用作「严重」——实心高强调,视觉上明显高于「高危」的软红描边。
  rose: "bg-rose-600 text-white border-rose-600 dark:bg-rose-600 dark:text-white",
  violet: "bg-violet-500/15 text-violet-600 dark:text-violet-400 border-violet-500/20",
  slate: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/20",
};

export const toneDot: Record<Tone, string> = {
  neutral: "bg-muted-foreground",
  blue: "bg-blue-500",
  green: "bg-emerald-500",
  amber: "bg-amber-500",
  red: "bg-red-500",
  rose: "bg-white",
  violet: "bg-violet-500",
  slate: "bg-slate-500",
};

interface StatusMeta {
  label: string;
  tone: Tone;
}

const intent: Record<string, StatusMeta> = {
  open: { label: "待领", tone: "slate" },
  running: { label: "执行中", tone: "blue" },
  paused: { label: "已暂停", tone: "amber" },
  done: { label: "已完成", tone: "green" },
  // blocked = 模型/API/网络故障重试用尽，这条意图基本没真正探成（非目标拦截）。
  blocked: { label: "执行出错", tone: "red" },
  // exhausted = 达到步数/时间预算被中途掐断、只写回部分结果（非方向已探尽）。
  exhausted: { label: "预算耗尽", tone: "violet" },
  // stopped = 历史软删除状态（保留,历史数据）。
  stopped: { label: "已停止", tone: "slate" },
  // deleted = 用户假删除了该意图（保留节点与血缘，删除原因见 delete_reason 字段）。
  deleted: { label: "已删除", tone: "slate" },
};

const task: Record<string, StatusMeta> = {
  created: { label: "已创建", tone: "slate" },
  queued: { label: "排队中", tone: "amber" },
  running: { label: "运行中", tone: "blue" },
  paused: { label: "已暂停", tone: "amber" },
  done: { label: "已完成", tone: "green" },
  failed: { label: "失败", tone: "red" },
  timeout: { label: "已超时", tone: "amber" },
};

const severity: Record<string, StatusMeta> = {
  critical: { label: "严重", tone: "rose" },
  high: { label: "高危", tone: "red" },
  medium: { label: "中危", tone: "amber" },
  low: { label: "低危", tone: "slate" },
};

const finding: Record<string, StatusMeta> = {
  pending: { label: "待处理", tone: "amber" },
  in_progress: { label: "处理中", tone: "blue" },
  confirmed: { label: "已确认", tone: "red" },
  resolved: { label: "已处理", tone: "green" },
  fixed: { label: "已修复", tone: "green" },
  false_positive: { label: "误报", tone: "slate" },
  dismissed: { label: "已排除", tone: "slate" },
  ignored: { label: "忽略", tone: "neutral" },
  duplicate: { label: "重复", tone: "neutral" },
  risk_accepted: { label: "风险接受", tone: "violet" },
};

// 自动分诊结论，与人工处置的 finding 状态分开展示。
const triage: Record<string, StatusMeta> = {
  confirmed: { label: "已核验", tone: "green" },
  verifying: { label: "复核中", tone: "blue" },
  rejected: { label: "未通过", tone: "slate" },
  stale: { label: "已失效", tone: "amber" },
};

const engine: Record<string, StatusMeta> = {
  exploring: { label: "探索中", tone: "blue" },
  paused: { label: "已暂停", tone: "amber" },
  stalled: { label: "停滞", tone: "red" },
  idle: { label: "空闲", tone: "neutral" },
};

const goal: Record<string, StatusMeta> = {
  open: { label: "进行中", tone: "blue" },
  met: { label: "已达成", tone: "green" },
  abandoned: { label: "已放弃", tone: "slate" },
};

const goalStatus: Record<string, StatusMeta> = {
  met: { label: "目标已达成", tone: "green" },
  partial: { label: "部分达成", tone: "amber" },
  unmet: { label: "未达成", tone: "slate" },
  not_applicable: { label: "不适用", tone: "neutral" },
};

const finishReason: Record<string, StatusMeta> = {
  completed: { label: "正常完成", tone: "green" },
  timeout: { label: "时限到期", tone: "amber" },
  budget_exhausted: { label: "预算耗尽", tone: "violet" },
  user_stopped: { label: "人工停止", tone: "slate" },
  emergency_stopped: { label: "紧急停止", tone: "red" },
  manual_finish: { label: "人工收尾", tone: "blue" },
  failed: { label: "执行故障", tone: "red" },
  unknown: { label: "未知", tone: "neutral" },
};

const foothold: Record<string, StatusMeta> = {
  active: { label: "正常", tone: "green" },
  degraded: { label: "降级", tone: "amber" },
  lost: { label: "断开", tone: "red" },
  expired: { label: "已过期", tone: "neutral" },
  superseded: { label: "已归档", tone: "slate" },
};

const credentialHealth: Record<string, StatusMeta> = {
  ok: { label: "已验证", tone: "green" },
  unknown: { label: "待验证", tone: "slate" },
  failed: { label: "冷却中", tone: "amber" },
  locked: { label: "已冻结", tone: "red" },
};

// Route lifecycle is a projection of intent states; reuse the same color
// semantics as the intent domain instead of a page-local palette.
const route: Record<string, StatusMeta> = {
  proposed: { label: "待执行", tone: "slate" },
  active: { label: "进行中", tone: "blue" },
  paused: { label: "已暂停", tone: "amber" },
  succeeded: { label: "已达成", tone: "green" },
  blocked: { label: "受阻", tone: "red" },
  exhausted: { label: "预算耗尽", tone: "violet" },
  stopped: { label: "已停止", tone: "slate" },
  superseded: { label: "已被取代", tone: "slate" },
};

// 路线自治调度状态：区分正常轮转、连续空跑挂起、冷却让位。
const routeAutonomy: Record<string, StatusMeta> = {
  active: { label: "正常轮转", tone: "blue" },
  suspended_dry: { label: "连续空跑挂起", tone: "amber" },
  parked_stagnant: { label: "冷却让位", tone: "violet" },
};

const audit: Record<string, StatusMeta> = {
  allow: { label: "放行", tone: "green" },
  block: { label: "拦截", tone: "red" },
};

const node: Record<string, StatusMeta> = {
  observed: { label: "观测", tone: "slate" },
  confirmed: { label: "确认", tone: "green" },
  tombstoned: { label: "废弃", tone: "neutral" },
};

// 推送投递状态。sending 使用 blue，表示已被领取并正在发送，与 pending 的等待语义区分。
const delivery: Record<string, StatusMeta> = {
  pending: { label: "待发送", tone: "amber" },
  sending: { label: "发送中", tone: "blue" },
  sent: { label: "已送达", tone: "green" },
  failed: { label: "失败", tone: "red" },
  skipped: { label: "已跳过", tone: "neutral" },
};

const maps = {
  intent,
  task,
  severity,
  finding,
  triage,
  engine,
  goal,
  goalStatus,
  finishReason,
  foothold,
  credentialHealth,
  route,
  routeAutonomy,
  audit,
  node,
  delivery,
} as const;

export type StatusDomain = keyof typeof maps;

export function statusMeta(domain: StatusDomain, key: string): StatusMeta {
  return maps[domain][key] ?? { label: key, tone: "neutral" };
}
