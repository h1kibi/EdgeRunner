"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  ClockIcon,
  NetworkIcon,
  ShieldCheckIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { PanelTitle } from "@/components/panel-title";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { sidebarTitles } from "@/navigation/sidebar/titles";

import "./overview.css";

// ── chart constants ───────────────────────────────────────────────────────────

const dailyTrendConfig = {
  input: { label: "输入", color: "var(--preview-chart-input, hsl(217 91% 60%))" },
  output: { label: "输出", color: "var(--preview-chart-output, hsl(263 70% 60%))" },
  cacheRead: { label: "缓存读", color: "var(--preview-chart-cache, hsl(160 60% 45%))" },
} satisfies ChartConfig;

// ── helpers ──────────────────────────────────────────────────────────────────

function fmtRel(ts?: string | number): string {
  if (!ts) return "—";
  const ms = Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts as string));
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s} 秒前`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} 分钟前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} 小时前`;
  return `${Math.floor(h / 24)} 天前`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  root_domain: "根域名",
  ip: "IP",
  subdomain: "子域名",
  app: "应用",
  service: "服务",
  endpoint: "端点",
};

const ACTIVITY_LABELS: Record<string, string> = {
  tool_use: "工具调用",
  tool_result: "工具结果",
  text: "文本",
  thinking: "思考",
  result: "结果",
};

const ASSET_COLORS: Record<string, string> = {
  root_domain: "bg-blue-500",
  ip: "bg-indigo-400",
  subdomain: "bg-violet-500",
  app: "bg-orange-400",
  service: "bg-cyan-500",
  endpoint: "bg-emerald-500",
};

function statusColor(code: number): string {
  if (code < 300) return "text-emerald-500";
  if (code < 400) return "text-blue-400";
  if (code < 500) return "text-amber-400";
  return "text-red-400";
}

function statusBg(code: number): string {
  if (code < 300) return "bg-emerald-500";
  if (code < 400) return "bg-blue-400";
  if (code < 500) return "bg-amber-400";
  return "bg-red-400";
}

// ── sub-components ────────────────────────────────────────────────────────────

function LiveDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-1.5 shrink-0 animate-pulse rounded-full bg-blue-400", className)} />;
}

function SectionTitle({
  icon: Icon,
  children,
  sub,
}: {
  icon: React.ElementType;
  children: React.ReactNode;
  sub?: React.ReactNode;
}) {
  return (
    <div className="overview-section">
      <h2>
        <Icon aria-hidden="true" />
        {children}
      </h2>
      {sub && <span className="text-muted-foreground text-xs">{sub}</span>}
    </div>
  );
}

// ── page ─────────────────────────────────────────────────────────────────────

export default function DashboardPage() {
  // data state
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [_tokens, setTokens] = React.useState<TokenTotal | null>(null);
  const [convTokens, setConvTokens] = React.useState<ConvTokenSummary[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [_agents, setAgents] = React.useState<Agent[]>([]);
  const [_mcpServers, setMcpServers] = React.useState<MCPServer[]>([]);
  const [_skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);

  // The task list is the most expensive dashboard source. Poll it independently
  // so a large history cannot hold back every other dashboard panel.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    let signature = "";
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const tr = await api.tasks();
        if (!alive) return;
        const nextSignature = JSON.stringify(tr.tasks);
        if (nextSignature !== signature) {
          signature = nextSignature;
          setTasks(tr.tasks);
        }
      } catch {
        /* transient errors — next poll retries */
      } finally {
        loading = false;
      }
    };
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // The remaining fast sources stay batched so one poll causes a single render.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [findings, stats, settings, pending, activity, tokens, conversationTokens] = await Promise.all([
          api.findings(),
          api.stats(),
          api.settings(),
          api.interceptPending(),
          api.activity(undefined, { limit: 30 }),
          api.tokenStats(),
          api.conversationTokens(),
        ]);
        if (!alive) return;
        setFindings(findings);
        setStats(stats);
        setSettings(settings);
        setPending(pending);
        setActivity(activity.items);
        setTokens(tokens.total ?? null);
        setConvTokens(conversationTokens);
      } catch {
        // Preserve stale data and retry on the next interval.
      } finally {
        loading = false;
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // slow poll: traffic, assets, system-static (every 15s)
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [traf, counts, agentList, mcpList, skillList, toolList, profileList, usage] = await Promise.all([
          api.traffic(0, 50),
          api.assetCounts(),
          api.agents(),
          api.mcpServers(),
          api.skills(),
          api.tools(),
          api.llmProfiles(),
          api.usageStats(365),
        ]);
        if (!alive) return;
        setTraffic(traf.exchanges ?? []);
        setAssetCounts(counts ?? {});
        setAgents(agentList);
        setMcpServers(mcpList);
        setSkills(skillList);
        setTools(toolList);
        setLLMProfiles(profileList);
        setUsageStats(usage);
      } catch {
        /* transient errors */
      }
    };
    void load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // ── derived ───────────────────────────────────────────────────────────────

  const tasksByStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const t of tasks) m[t.status] = (m[t.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const findingsBySev = React.useMemo(() => {
    const m = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (f.severity in m) m[f.severity as keyof typeof m]++;
    }
    return m;
  }, [findings]);

  const sortedTasks = React.useMemo(
    () =>
      [...tasks]
        .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
        .slice(0, 5),
    [tasks],
  );

  const recentFindings = React.useMemo(
    () => [...findings].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 8),
    [findings],
  );

  const recentActivity = React.useMemo(
    () =>
      [...activity]
        .filter((a) => a.kind !== "usage")
        .sort((a, b) => b.seq - a.seq)
        .slice(0, 6),
    [activity],
  );

  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);

  // asset type breakdown
  const assetByType = React.useMemo(() => {
    return Object.entries(assetCounts)
      .filter(([, n]) => n > 0)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 8);
  }, [assetCounts]);

  const assetMax = assetByType[0]?.[1] ?? 1;

  // traffic status code breakdown
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) {
      const bucket = Math.floor(e.status / 100) * 100;
      m[bucket] = (m[bucket] ?? 0) + 1;
    }
    return Object.entries(m)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, n]) => ({ code: Number(code), n }));
  }, [traffic]);

  const trafficMax = Math.max(...trafficByCodes.map((x) => x.n), 1);
  const recentTraffic = [...traffic].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 5);

  // system
  const activeProfile = llmProfiles.find((p) => p.is_default);
  const _enabledTools = tools.filter((t) => t.enabled);
  const pendingCount = pending.length;

  // ── token stats per LLM profile ──────────────────────────────────────────
  // tasks whose llm_profile_id is null/undefined used the active default profile
  const defaultProfileId = activeProfile ? Number(activeProfile.id) : null;

  // 数据源开关：旧版 = activity（task.tokens + 会话），新版 = llm_usage 计量账本。
  const [tokenVersion, setTokenVersion] = React.useState<"old" | "new">("old");
  // selected profile tab: "all" = 全部; number = specific profile id
  const [tokenTab, setTokenTab] = React.useState<number | null | "all">("all");
  // day range for the daily bar chart
  const [tokenDays, setTokenDays] = React.useState<7 | 30 | 90 | 180 | 365>(MOCK ? 365 : 30);

  // profile 名 → id，用于把 llm_usage 的 profile_name 映射到现有 profile 分栏。
  const profileIdByName = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const p of llmProfiles) m.set(p.name, Number(p.id));
    return m;
  }, [llmProfiles]);

  type Bucket = { input: number; output: number; cacheRead: number; cacheWrite: number; taskCount: number };

  // 旧版：按 profile 归桶（来自 activity 的 task.tokens + 会话用量）。
  const tokenByProfileOld = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    const fold = (key: number | null, inp: number, out: number, cr: number, cw: number, addTask: boolean) => {
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + inp,
        output: prev.output + out,
        cacheRead: prev.cacheRead + cr,
        cacheWrite: prev.cacheWrite + cw,
        taskCount: prev.taskCount + (addTask ? 1 : 0),
      });
    };
    for (const t of tasks) {
      fold(
        t.llm_profile_id ?? defaultProfileId,
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
        t.tokens?.cache_write_tokens ?? 0,
        true,
      );
    }
    for (const c of convTokens) {
      fold(
        c.llm_profile_id ?? defaultProfileId,
        c.input_tokens,
        c.output_tokens,
        c.cache_read_tokens,
        c.cache_write_tokens,
        false,
      );
    }
    return m;
  }, [tasks, convTokens, defaultProfileId]);

  // 新版：按 profile 归桶（来自 llm_usage 全局聚合，逐次调用精确）。
  const tokenByProfileNew = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    for (const p of usageStats?.by_profile ?? []) {
      // 未匹配到现有 profile（改名/删除/空名）→ 落到默认桶，仍计入「全部」。
      const key = profileIdByName.get(p.profile_name) ?? defaultProfileId;
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + p.input_tokens,
        output: prev.output + p.output_tokens,
        cacheRead: prev.cacheRead + p.cache_read_tokens,
        cacheWrite: prev.cacheWrite + p.cache_write_tokens,
        taskCount: prev.taskCount + p.tasks,
      });
    }
    return m;
  }, [usageStats, profileIdByName, defaultProfileId]);

  const tokenByProfile = tokenVersion === "new" ? tokenByProfileNew : tokenByProfileOld;

  const displayedTokens = React.useMemo(() => {
    if (tokenTab === "all") {
      let input = 0,
        output = 0,
        cacheRead = 0,
        cacheWrite = 0,
        taskCount = 0;
      for (const v of tokenByProfile.values()) {
        input += v.input;
        output += v.output;
        cacheRead += v.cacheRead;
        cacheWrite += v.cacheWrite;
        taskCount += v.taskCount;
      }
      return { input, output, cacheRead, cacheWrite, taskCount };
    }
    const v = tokenByProfile.get(tokenTab as number | null);
    return v
      ? { input: v.input, output: v.output, cacheRead: v.cacheRead, cacheWrite: v.cacheWrite, taskCount: v.taskCount }
      : { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
  }, [tokenTab, tokenByProfile]);

  // 旧版每日：把任务/会话的总量按其创建日期归桶（近似，非真实每日消耗）。
  const dailyTokenDataOld = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    const fold = (date: string, inp: number, out: number, cr: number) => {
      if (date < cutoff) return;
      const prev = m.get(date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(date, { input: prev.input + inp, output: prev.output + out, cacheRead: prev.cacheRead + cr });
    };
    for (const t of tasks) {
      if (tokenTab !== "all" && (t.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(
        t.created_at.slice(0, 10),
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
      );
    }
    for (const c of convTokens) {
      if (tokenTab !== "all" && (c.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(c.created_at.slice(0, 10), c.input_tokens, c.output_tokens, c.cache_read_tokens);
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [tasks, convTokens, tokenDays, tokenTab, defaultProfileId]);

  // 新版每日：来自 llm_usage 的真实每日消耗（ts 是实际调用时刻）。
  const dailyTokenDataNew = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    for (const d of usageStats?.daily ?? []) {
      if (d.date < cutoff) continue;
      if (tokenTab !== "all" && (profileIdByName.get(d.profile_name) ?? defaultProfileId) !== tokenTab) continue;
      const prev = m.get(d.date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(d.date, {
        input: prev.input + d.input_tokens,
        output: prev.output + d.output_tokens,
        cacheRead: prev.cacheRead + d.cache_read_tokens,
      });
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [usageStats, tokenDays, tokenTab, profileIdByName, defaultProfileId]);

  const dailyTokenData = tokenVersion === "new" ? dailyTokenDataNew : dailyTokenDataOld;
  const tokenTotal = displayedTokens.input + displayedTokens.output;
  const cacheRate =
    displayedTokens.input > 0 ? Math.round((displayedTokens.cacheRead / displayedTokens.input) * 100) : 0;

  function _workerColor(w: string): string {
    if (w === "planner") return "text-violet-400";
    if (w === "mainagent") return "text-cyan-400";
    return "text-blue-400";
  }

  function workerBg(w: string): string {
    if (w === "planner") return "bg-violet-500/10 text-violet-400 border-violet-500/20";
    if (w === "mainagent") return "bg-cyan-500/10 text-cyan-400 border-cyan-500/20";
    return "bg-blue-500/10 text-blue-400 border-blue-500/20";
  }

  // ── render ────────────────────────────────────────────────────────────────

  return (
    <div data-preview-overview className="flex flex-1 flex-col gap-4 pb-6">
      <div className="overview-heading">
        <PanelTitle module="dashboard" />
        {pendingCount > 0 && (
          <Link href="/system/intercept/approvals">
            <ShieldCheckIcon aria-hidden="true" />
            待审批 {pendingCount}
            <ArrowUpRightIcon aria-hidden="true" />
          </Link>
        )}
      </div>

      {/* ── Row 1: 5 stat cards ── */}
      <div data-preview-metrics>
        {/* 活跃任务 */}
        <Card data-metric="tasks">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
              <TargetIcon className="size-3" /> 活跃任务
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className="font-semibold text-2xl tabular-nums">{tasksByStatus.running ?? 0}</span>
              <span className="text-muted-foreground text-xs">/ {tasks.length}</span>
            </div>
          </CardHeader>
          <CardContent>
            {(tasksByStatus.running ?? 0) > 0 && <span>探索 {tasksByStatus.running}</span>}
            {(tasksByStatus.paused ?? 0) > 0 && <span>暂停 {tasksByStatus.paused}</span>}
            {(tasksByStatus.done ?? 0) > 0 && <span>完成 {tasksByStatus.done}</span>}
            {tasks.length === 0 && <span className="text-muted-foreground">暂无任务</span>}
          </CardContent>
        </Card>

        {/* 确认发现 */}
        <Card data-metric="findings">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
              <BugIcon className="size-3" /> 确认发现
            </div>
            <div className="font-semibold text-2xl tabular-nums">{findings.length}</div>
          </CardHeader>
          <CardContent>
            <span>严重 {findingsBySev.critical}</span>
            <span>高危 {findingsBySev.high}</span>
            <span>中危 {findingsBySev.medium}</span>
            <span>低危 {findingsBySev.low}</span>
          </CardContent>
        </Card>

        {/* 资产节点 */}
        <Card data-metric="assets">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
              <NetworkIcon className="size-3" /> 资产节点
            </div>
            <div className="font-semibold text-2xl tabular-nums">{totalAssets}</div>
          </CardHeader>
          <CardContent>跨任务共享</CardContent>
        </Card>

        {/* 流量交互 */}
        <Card data-metric="traffic">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
              <ActivityIcon className="size-3" /> 流量交互
            </div>
            <div className="font-semibold text-2xl tabular-nums">{traffic.length}</div>
          </CardHeader>
          <CardContent>
            {settings?.traffic_capture ? (
              <>
                <LiveDot />
                <span>录制中</span>
              </>
            ) : (
              <span>捕获未开启</span>
            )}
          </CardContent>
        </Card>

        {/* LLM 用量 */}
        <Card data-metric="tokens">
          <CardHeader className="pb-0">
            <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
              <ZapIcon className="size-3" /> Token 用量
            </div>
            <div className="font-semibold text-2xl tabular-nums">{fmtTokens(tokenTotal)}</div>
          </CardHeader>
          <CardContent>
            <span>输入 {fmtTokens(displayedTokens.input)}</span>
            <span>含缓存 {fmtTokens(displayedTokens.cacheRead)}</span>
            <span>输出 {fmtTokens(displayedTokens.output)}</span>
          </CardContent>
        </Card>
      </div>

      {/* ── Row 2: LLM Token 消耗 ── */}
      <Card className="overview-usage">
        {/* Header */}
        <div className="overview-section">
          <h2>
            <ZapIcon aria-hidden="true" />
            Token 消耗
          </h2>
          <div className="overview-switches overview-source">
            {(
              [
                { v: "old", label: "任务统计" },
                { v: "new", label: "调用统计" },
              ] as const
            ).map(({ v, label }) => (
              <button
                type="button"
                key={v}
                aria-pressed={tokenVersion === v}
                onClick={() => setTokenVersion(v)}
                title={v === "new" ? "按每次调用统计，包含中断消耗" : "按任务和会话统计，包含历史任务"}
              >
                {label}
              </button>
            ))}
          </div>
          {/* Profile tabs */}
          <div className="overview-switches overview-models">
            <button type="button" onClick={() => setTokenTab("all")} aria-pressed={tokenTab === "all"}>
              全部
            </button>
            {llmProfiles.map((p) => {
              const key = Number(p.id);
              const resolvedKey = p.is_default && !tokenByProfile.has(key) ? defaultProfileId : key;
              return (
                <button
                  type="button"
                  key={p.id}
                  onClick={() => setTokenTab(resolvedKey)}
                  aria-pressed={tokenTab === resolvedKey}
                  className={tokenByProfile.has(resolvedKey) ? undefined : "opacity-60"}
                >
                  {p.name}
                  {p.is_default && <span>默认</span>}
                </button>
              );
            })}
          </div>
        </div>

        <div className="overview-usage-grid">
          <div className="overview-breakdown">
            <div className="overview-gauge" style={{ "--cache-rate": `${cacheRate}%` } as React.CSSProperties}>
              <strong>{cacheRate}%</strong>
              <span>缓存命中率</span>
            </div>
            <div className="overview-amounts grid gap-3">
              <div className="flex flex-wrap items-baseline justify-between gap-1">
                <strong className="font-mono text-xl">{fmtTokens(tokenTotal)}</strong>
                <span>{displayedTokens.taskCount} 个任务</span>
              </div>
              {[
                { label: "未缓存输入", value: displayedTokens.input - displayedTokens.cacheRead, key: "input" },
                { label: "缓存命中", value: displayedTokens.cacheRead, key: "cacheRead" },
                { label: "输出", value: displayedTokens.output, key: "output" },
              ].map(({ label, value, key }) => (
                <div key={key}>
                  <div className="mb-1 flex justify-between gap-2">
                    <span>{label}</span>
                    <span className="font-mono font-semibold">{fmtTokens(value)}</span>
                  </div>
                  <div className="overview-meter">
                    <div
                      style={{
                        width: `${tokenTotal > 0 ? (value / tokenTotal) * 100 : 0}%`,
                        background: dailyTrendConfig[key as keyof typeof dailyTrendConfig].color,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="overview-trend flex min-w-0 flex-col">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex gap-3 text-muted-foreground text-xs">
                {(["input", "output", "cacheRead"] as const).map((k) => (
                  <span key={k} className="flex items-center gap-1">
                    <span className="overview-swatch" style={{ background: dailyTrendConfig[k].color }} />
                    {dailyTrendConfig[k].label}
                  </span>
                ))}
              </div>
              <div className="overview-switches">
                {(
                  [
                    { days: 7, label: "7 天" },
                    { days: 30, label: "30 天" },
                    { days: 90, label: "90 天" },
                    { days: 180, label: "半年" },
                    { days: 365, label: "一年" },
                  ] as const
                ).map(({ days, label }) => (
                  <button type="button" key={days} onClick={() => setTokenDays(days)} aria-pressed={tokenDays === days}>
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {dailyTokenData.length === 0 ? (
              <div
                className="flex flex-1 items-center justify-center border border-dashed text-muted-foreground text-xs"
                style={{ minHeight: 180 }}
              >
                暂无数据
              </div>
            ) : (
              <ChartContainer config={dailyTrendConfig} className="aspect-auto h-48 w-full">
                <BarChart data={dailyTokenData} margin={{ top: 10, right: 4, bottom: 0, left: 0 }} maxBarSize={28}>
                  <CartesianGrid vertical={false} strokeDasharray="3 5" />
                  <XAxis
                    dataKey="date"
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 11 }}
                    tickMargin={6}
                    interval="preserveStartEnd"
                  />
                  <YAxis
                    tickFormatter={(v) => fmtTokens(Number(v))}
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 11 }}
                    width={44}
                  />
                  <ChartTooltip
                    cursor={false}
                    content={
                      <ChartTooltipContent
                        indicator="line"
                        formatter={(value, name) => (
                          <div className="flex w-full items-center justify-between gap-4">
                            <span>
                              {(dailyTrendConfig as Record<string, { label: string }>)[String(name)]?.label ??
                                String(name)}
                            </span>
                            <span className="font-mono font-semibold tabular-nums">{fmtTokens(Number(value))}</span>
                          </div>
                        )}
                      />
                    }
                  />
                  {/* 输入量包含缓存读取量，三列并排展示。 */}
                  <Bar dataKey="input" fill="var(--color-input)" />
                  <Bar dataKey="output" fill="var(--color-output)" />
                  <Bar dataKey="cacheRead" fill="var(--color-cacheRead)" />
                </BarChart>
              </ChartContainer>
            )}
          </div>
        </div>
      </Card>

      {/* ── Row 3: 活动流 | 发现 ── */}
      <div className="overview-streams">
        {/* 活动流 */}
        <Card className="p-4">
          <div className="overview-section">
            <h2>
              <ActivityIcon aria-hidden="true" />
              活动流
            </h2>
            <div className="flex items-center gap-2">
              <span className="text-muted-foreground text-xs">
                {activity.filter((a) => a.kind !== "usage").length} 条事件
              </span>
              <Link href="/function/tasks" className="flex items-center gap-0.5 text-xs">
                {sidebarTitles.tasks} <ArrowUpRightIcon className="size-3" />
              </Link>
            </div>
          </div>

          <div className="flex flex-wrap gap-x-4 gap-y-1 empty:hidden">
            {Object.entries(ACTIVITY_LABELS).map(([kind, label]) => {
              const count = activity.filter((a) => a.kind === kind).length;
              if (count === 0) return null;
              return (
                <span key={kind} className="text-muted-foreground text-xs">
                  {label} <strong className="text-foreground">{count}</strong>
                </span>
              );
            })}
          </div>

          <div className="divide-y">
            {recentActivity.length === 0 ? (
              <div className="py-4 text-center text-muted-foreground text-xs">暂无活动记录</div>
            ) : (
              recentActivity.map((a) => (
                <div key={a.seq} className="flex gap-2.5 py-2">
                  <span
                    className={cn("shrink-0 self-start border px-1.5 py-0.5 font-mono text-xs", workerBg(a.worker))}
                  >
                    {a.worker}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-[13px]">
                      {a.kind === "tool_use" && a.tool ? a.tool : (ACTIVITY_LABELS[a.kind] ?? a.kind)}
                    </div>
                    <div className="mt-0.5 truncate text-muted-foreground text-xs">{a.summary}</div>
                  </div>
                  <div className="shrink-0 text-right">
                    {a.kind === "tool_use" && a.tool && (
                      <Badge variant="outline" className="px-1.5 py-0 text-muted-foreground text-xs">
                        {ACTIVITY_LABELS[a.kind]}
                      </Badge>
                    )}
                    <div className="mt-0.5 text-muted-foreground text-xs tabular-nums">{fmtRel(a.ts)}</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>

        {/* 发现 */}
        <Card className="p-4">
          <div className="overview-section">
            <h2>
              <BugIcon aria-hidden="true" />
              {sidebarTitles.findings}
            </h2>
            <Link href="/function/findings" className="flex items-center gap-0.5 text-xs">
              全部 <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>

          <div className="divide-y">
            {recentFindings.length === 0 ? (
              <div className="py-4 text-center text-muted-foreground text-xs">暂无发现</div>
            ) : (
              recentFindings.map((f) => (
                <div key={f.id} className="flex items-start gap-2 py-2">
                  <StatusBadge domain="severity" value={f.severity} className="mt-0.5 shrink-0 px-1.5 py-0 text-xs" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-[13px]">{f.vulnclass}</span>
                      {f.task_description && (
                        <span className="truncate text-muted-foreground text-xs">{f.task_description}</span>
                      )}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-muted-foreground text-xs leading-snug">{f.summary}</div>
                  </div>
                  <span className="shrink-0 text-muted-foreground text-xs tabular-nums">{fmtRel(f.ts)}</span>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>

      {/* ── Row 4: 任务表格 ── */}
      <Card className="overview-tasks">
        <div className="overview-section">
          <h2>
            <ClockIcon aria-hidden="true" />
            {sidebarTitles.tasks}
          </h2>
          <div className="flex items-center gap-2">
            <span className="text-muted-foreground text-xs">{tasks.length} 个任务</span>
            <Link href="/function/tasks" className="flex items-center gap-0.5 text-xs">
              全部 <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[42rem] border-collapse text-xs">
            <thead>
              <tr className="border-b">
                {["任务", "状态", "引擎", "目标进度", "在途", "最近活动"].map((h) => (
                  <th key={h} className="px-4 py-2 text-left font-semibold text-muted-foreground tracking-widest">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sortedTasks.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-muted-foreground">
                    暂无任务
                  </td>
                </tr>
              ) : (
                sortedTasks.map((t) => {
                  const goalsPct = t.goals_total ? Math.round(((t.goals_met ?? 0) / t.goals_total) * 100) : null;
                  return (
                    <tr key={t.id} className="border-b transition-colors last:border-0 hover:bg-muted/30">
                      <td className="max-w-xs px-4 py-3">
                        <Link href={`/function/tasks/detail?id=${t.id}`} className="group flex flex-col">
                          <span className="truncate font-medium group-hover:underline">{t.description}</span>
                          <span className="mt-0.5 truncate font-mono text-muted-foreground">{t.id}</span>
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge domain="task" value={t.status} dot className="px-1.5 py-0 text-xs" />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge domain="engine" value={t.engine_mode ?? "idle"} className="px-1.5 py-0 text-xs" />
                      </td>
                      <td className="px-4 py-3">
                        {goalsPct !== null ? (
                          <div className="flex items-center gap-2">
                            <Progress value={goalsPct} className="h-1 w-14" />
                            <span className="text-muted-foreground tabular-nums">
                              {t.goals_met ?? 0}/{t.goals_total}
                            </span>
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 tabular-nums">
                        {(t.in_flight ?? 0) > 0 ? (
                          <span className="font-semibold">{t.in_flight}</span>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-muted-foreground tabular-nums">
                        {fmtRel(t.last_activity_unix ?? t.created_unix)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* ── Row 5: 资产分布 | 流量状态码 | 拦截 & 待审批 ── */}
      <div className="overview-details">
        {/* 资产分布 */}
        <Card className="p-4">
          <SectionTitle icon={NetworkIcon}>资产分布</SectionTitle>

          {assetByType.length === 0 ? (
            <div className="py-6 text-center text-muted-foreground text-xs">暂无资产数据</div>
          ) : (
            <div className="flex flex-col gap-2">
              {assetByType.map(([type, count]) => (
                <div key={type} className="flex items-center gap-2 text-xs">
                  <span className="w-10 shrink-0 text-right text-muted-foreground">
                    {ASSET_TYPE_LABELS[type] ?? type}
                  </span>
                  <div className="overview-meter flex-1">
                    <div
                      className={ASSET_COLORS[type] ?? "bg-slate-400"}
                      style={{ width: `${(count / assetMax) * 100}%` }}
                    />
                  </div>
                  <span className="w-4 text-right tabular-nums">{count}</span>
                </div>
              ))}
            </div>
          )}

          <div className="mt-3 border-t pt-3 text-muted-foreground text-xs">共 {totalAssets} 个节点</div>
        </Card>

        {/* 流量状态码 */}
        <Card className="p-4">
          <SectionTitle icon={ActivityIcon} sub={`${traffic.length} 次请求`}>
            流量状态码
          </SectionTitle>

          {/* bar chart */}
          {trafficByCodes.length === 0 ? (
            <div className="py-6 text-center text-muted-foreground text-xs">暂无流量数据</div>
          ) : (
            <>
              <div className="flex items-end gap-2">
                {trafficByCodes.map(({ code, n }) => (
                  <div key={code} className="flex flex-1 flex-col items-center gap-1">
                    <span className="text-muted-foreground text-xs tabular-nums">{n}</span>
                    <div
                      className={cn("min-h-1 w-full", statusBg(code), "opacity-80")}
                      style={{ height: Math.max(4, (n / trafficMax) * 36) }}
                    />
                    <span className={cn("font-mono text-xs", statusColor(code))}>{code}</span>
                  </div>
                ))}
              </div>

              <div className="border-t pt-2.5">
                <div className="mb-1.5 text-muted-foreground text-xs">最近请求</div>
                <div className="flex flex-col gap-1.5">
                  {recentTraffic.map((e) => (
                    <div key={e.id} className="flex items-center gap-1.5 text-xs">
                      <span
                        className={cn(
                          "shrink-0 border px-1 py-0 font-mono text-xs",
                          e.method === "GET"
                            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                            : "border-blue-500/30 bg-blue-500/10 text-blue-400",
                        )}
                      >
                        {e.method}
                      </span>
                      <span className="min-w-0 flex-1 truncate text-muted-foreground">
                        {e.host}
                        {e.url.replace(/^https?:\/\/[^/]+/, "").substring(0, 30)}
                      </span>
                      <span className={cn("shrink-0 font-mono text-xs", statusColor(e.status))}>{e.status}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </Card>

        {/* 系统状态 & 待审批 */}
        <Card className="p-4">
          <SectionTitle icon={ShieldCheckIcon}>系统状态</SectionTitle>

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2">
              <div className="text-muted-foreground text-xs">LLM 配置</div>
              <Badge
                variant="outline"
                className={cn(
                  "text-xs",
                  stats?.llm_configured
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                    : "border-red-500/30 bg-red-500/10 text-red-400",
                )}
              >
                {stats?.llm_configured ? "已配置" : "未配置"}
              </Badge>
            </div>

            <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2">
              <div className="text-muted-foreground text-xs">流量捕获</div>
              <Badge
                variant="outline"
                className={cn(
                  "text-xs",
                  settings?.traffic_capture
                    ? "border-violet-500/30 bg-violet-500/10 text-violet-400"
                    : "text-muted-foreground",
                )}
              >
                {settings?.traffic_capture ? "开启" : "关闭"}
              </Badge>
            </div>

            {activeProfile && (
              <div className="flex items-center justify-between rounded-lg border bg-muted/20 px-3 py-2">
                <div className="text-muted-foreground text-xs">激活模型</div>
                <span className="font-mono text-xs">{activeProfile.model}</span>
              </div>
            )}
          </div>

          {/* pending approvals */}
          {pendingCount > 0 && (
            <div className="mt-3">
              <div className="mb-1.5 font-medium text-amber-400 text-xs">待审批 ({pendingCount})</div>
              <div className="flex flex-col gap-1.5">
                {pending.slice(0, 3).map((p) => (
                  <Link
                    key={p.id}
                    href="/system/intercept/approvals"
                    className="flex items-center justify-between rounded-lg border border-amber-500/20 bg-amber-500/5 px-2.5 py-2 hover:bg-amber-500/10"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-xs">{p.tool_name}</div>
                      <div className="text-muted-foreground text-xs">{p.agent_name}</div>
                    </div>
                    <ArrowUpRightIcon className="size-3 shrink-0 text-amber-400" />
                  </Link>
                ))}
                {pendingCount > 3 && (
                  <Link
                    href="/system/intercept/approvals"
                    className="text-center text-muted-foreground text-xs hover:text-foreground"
                  >
                    还有 {pendingCount - 3} 条…
                  </Link>
                )}
              </div>
            </div>
          )}

          {pendingCount === 0 && (
            <div className="mt-3 rounded-lg border bg-muted/10 px-3 py-3 text-center text-muted-foreground text-xs">
              <ShieldCheckIcon className="mx-auto mb-1 size-4 text-emerald-500/50" />
              无待审批拦截
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
