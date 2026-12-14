"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  BrainIcon,
  CheckIcon,
  CircleAlertIcon,
  PauseIcon,
  PlayIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { ENGAGEMENT_LABEL } from "@/lib/engagement";
import { CHANNEL_KIND_LABEL, CHANNEL_STATE_LABEL } from "@/lib/task-channel";
import type { LLMProfile, Task, TaskCleanupItem } from "@/lib/types";

import { AssetsTab } from "./_tabs/assets-tab";
import { BoundaryTab } from "./_tabs/boundary-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { CyberspaceTab } from "./_tabs/cyberspace-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { IntelligenceTab } from "./_tabs/intelligence-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";

const TABS = [
  { value: "sessions", label: "会话" },
  { value: "overview", label: "总览" },
  { value: "boundary", label: "授权与清理" },
  { value: "graph", label: "探索链路" },
  { value: "intelligence", label: "情报" },
  { value: "broadcast", label: "播报板" },
  { value: "findings", label: "发现" },
  { value: "retests", label: "复测" },
  { value: "assets", label: "测试资产" },
  { value: "coverage", label: "资产覆盖图" },
  { value: "cyberspace", label: "空间搜索" },
  { value: "intercept", label: "拦截审批" },
  { value: "report", label: "报告" },
];

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // 任何状态都可以改链,终态也不例外:任务结束后主 Agent 对话仍走这条链,
  // 链上模型出问题时必须能换掉,否则已完成任务就没法继续交互。
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? "配置链已耗尽"
    : (activeProfile?.name ?? (activeID ? `配置 #${activeID}` : "跟随默认配置"));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [currentLabel, activeProfile?.model, backupCount > 0 ? `${backupCount} 个备用` : ""]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = "调整顺序或当前配置后，将从下一次 LLM 调用开始生效。";
  if (terminal) editorDescription = "任务已结束，改动只影响后续的主 Agent 对话。";
  let saveLabel = "保存";
  if (exhausted) saveLabel = "保存并重置";
  if (saving) saveLabel = "保存中";

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? `LLM 配置已更新，并恢复 ${result.reopened_intents} 条额度阻塞意图`
            : "LLM 配置已更新",
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error(`更新失败：${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label="查看或切换任务 LLM 配置"
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {backupCount > 0 && <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>任务 LLM 配置链</PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>配置链额度已耗尽</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ?? "所有已选配置均被判定为额度不足。保存配置链可重置故障状态。"}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            关闭
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("sessions");
  const [interceptPendingCount, setInterceptPendingCount] = React.useState(0);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);
  const [stopOpen, setStopOpen] = React.useState(false);
  const [clearOpen, setClearOpen] = React.useState(false);
  const [stopReason, setStopReason] = React.useState("");
  const [clearReason, setClearReason] = React.useState("");
  const [emergencyBusy, setEmergencyBusy] = React.useState(false);
  const [cleanup, setCleanup] = React.useState<TaskCleanupItem[]>([]);
  const [cleanupIncomplete, setCleanupIncomplete] = React.useState(false);
  const [cleanupError, setCleanupError] = React.useState("");

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  React.useEffect(() => {
    let alive = true;
    const load = () =>
      api
        .interceptTask(id)
        .then((rows) => {
          if (alive) setInterceptPendingCount(rows.filter((r) => r.status === "pending").length);
        })
        .catch(() => {
          // Polling is best-effort; the next interval retries automatically.
        });
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [id]);

  const taskLoadInFlight = React.useRef<string | null>(null);
  const load = React.useCallback(() => {
    if (taskLoadInFlight.current === id) return;
    taskLoadInFlight.current = id;
    Promise.all([api.task(id), api.stats(id).catch(() => null)])
      .then(([task, s]) => {
        if (taskLoadInFlight.current !== id) return;
        const base = { ...task };
        const at = s?.active_task;
        if (at) {
          base.in_flight = at.in_flight;
          base.goals_total = at.goals_total;
          base.goals_met = at.goals_met;
          base.engine_mode = s?.engine_mode ?? at.engine_mode;
          base.paused = at.paused;
          const lastActivity: unknown = at.last_activity;
          if (typeof lastActivity === "string" && lastActivity) {
            base.last_activity = lastActivity;
          } else if (typeof lastActivity === "number" && lastActivity > 0) {
            base.last_activity = new Date(lastActivity * 1000).toISOString();
          }
        }
        setTask(base);
        setPaused(at?.paused ?? base.paused ?? false);
      })
      .catch(() => {
        // Keep the last rendered task state during a transient poll failure.
      })
      .finally(() => {
        if (taskLoadInFlight.current === id) {
          taskLoadInFlight.current = null;
          setLoaded(true);
        }
      });
  }, [id]);
  React.useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [load]);

  // The stop response is not durable UI state. Re-read the cleanup inventory
  // whenever a stopped task is opened so a reload keeps the checklist and its
  // incomplete warning instead of silently dropping them.
  React.useEffect(() => {
    if (!task?.emergency_stopped) {
      setCleanup([]);
      setCleanupIncomplete(false);
      setCleanupError("");
      return;
    }
    let alive = true;
    api
      .taskCleanup(id)
      .then((result) => {
        if (!alive) return;
        setCleanup(result.cleanup ?? []);
        setCleanupIncomplete(Boolean(result.cleanup_incomplete));
        setCleanupError(result.cleanup_error ?? "");
      })
      .catch((error) => {
        if (!alive) return;
        setCleanupIncomplete(true);
        setCleanupError(error instanceof Error ? error.message : String(error));
      });
    return () => {
      alive = false;
    };
  }, [id, task?.emergency_stopped]);

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      toast.success(next ? "已暂停探索" : "已恢复探索");
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    }
  }

  async function emergencyStop() {
    const reason = stopReason.trim();
    if (!reason || emergencyBusy) return;
    setEmergencyBusy(true);
    try {
      const result = await api.emergencyStopTask(id, reason);
      setCleanup(result.cleanup ?? []);
      setCleanupIncomplete(Boolean(result.cleanup_incomplete));
      setCleanupError(result.cleanup_error ?? "");
      setStopReason("");
      setStopOpen(false);
      if (result.stop_error) {
        // The latch is active, but a persistence/audit step failed. Keep the
        // structured cleanup state visible and refresh instead of treating the
        // partial result as a failed stop.
        toast.warning(`任务已紧急停止，但部分收尾未完成：${result.stop_error}`);
      } else if (result.restart_protected) {
        toast.success("任务已紧急停止；停止状态已持久化，重启后仍然生效");
      } else {
        toast.warning("任务已紧急停止；持久化失败，重启前请人工确认停止状态");
      }
      load();
    } catch (error) {
      toast.error(`紧急停止失败：${(error as Error).message}`);
    } finally {
      setEmergencyBusy(false);
    }
  }

  async function clearEmergencyStop() {
    const reason = clearReason.trim();
    if (!reason || emergencyBusy) return;
    setEmergencyBusy(true);
    try {
      await api.clearEmergencyStopTask(id, reason);
      setCleanup([]);
      setCleanupIncomplete(false);
      setCleanupError("");
      setClearReason("");
      setClearOpen(false);
      toast.success("已解除紧急停止；任务保持终态，继续执行请手动重新运行");
      load();
    } catch (error) {
      toast.error(`解除紧急停止失败：${(error as Error).message}`);
    } finally {
      setEmergencyBusy(false);
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success("任务已加入归档队列");
      router.push("/function/tasks");
    } catch (error) {
      toast.error(`归档失败：${(error as Error).message}`);
      setArchiving(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `任务 ${id} 已被删除、归档或不存在` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> 返回任务列表
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? "排队中的任务必须先暂停" : "运行中的任务必须先暂停";
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = `任务被未归档任务 #${task.archive_blocked_by_task_id} 直接继承，请先归档依赖任务`;
  }
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = "暂停";
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? "已完成" : "已结束";
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = "恢复";
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? "归档任务" : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Top fixed area */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1 className="min-w-0 flex-1 truncate font-semibold text-sm" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <Badge variant="outline" title="任务授权模式">
            {task.engagement_type ? ENGAGEMENT_LABEL[task.engagement_type] : "未标注"}
          </Badge>
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-muted-foreground text-xs sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          {task.emergency_stopped ? (
            <AlertDialog open={clearOpen} onOpenChange={(next) => !emergencyBusy && setClearOpen(next)}>
              <AlertDialogTrigger asChild>
                <Button size="sm" variant="outline" disabled={emergencyBusy} aria-label="解除紧急停止">
                  <ShieldCheckIcon data-icon="inline-start" />
                  <span className="hidden sm:inline">解除停止</span>
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>解除任务 #{task.id} 的紧急停止？</AlertDialogTitle>
                  <AlertDialogDescription>
                    解除后只恢复工具调用开关，任务保持当前终态。若需继续执行，请另行重跑或恢复任务；恢复前系统会重新检查授权边界。
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="clear-stop-reason" className="text-muted-foreground text-xs">
                    解除原因（必填，进入审计记录）
                  </label>
                  <Textarea
                    id="clear-stop-reason"
                    value={clearReason}
                    onChange={(event) => setClearReason(event.target.value)}
                    placeholder="例如：目标侧残留已核对并清理，授权方确认恢复"
                  />
                </div>
                <AlertDialogFooter>
                  <AlertDialogCancel disabled={emergencyBusy}>取消</AlertDialogCancel>
                  <AlertDialogAction
                    disabled={emergencyBusy || !clearReason.trim()}
                    onClick={(event) => {
                      event.preventDefault();
                      void clearEmergencyStop();
                    }}
                  >
                    {emergencyBusy && <Spinner data-icon="inline-start" />}
                    确认解除
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <AlertDialog open={stopOpen} onOpenChange={(next) => !emergencyBusy && setStopOpen(next)}>
              <AlertDialogTrigger asChild>
                <Button size="sm" variant="destructive" disabled={emergencyBusy} aria-label="紧急停止任务">
                  <ShieldAlertIcon data-icon="inline-start" />
                  <span className="hidden sm:inline">紧急停止</span>
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>紧急停止任务 #{task.id}？</AlertDialogTitle>
                  <AlertDialogDescription>
                    立即拒绝后续工具调用，取消 Planner、Worker 与主 Agent
                    运行，关闭受控跳板和监听器，并保留目标侧清理清单。停止不会自动删除目标侧资源。
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="emergency-stop-reason" className="text-muted-foreground text-xs">
                    停止原因（必填，进入审计记录）
                  </label>
                  <Textarea
                    id="emergency-stop-reason"
                    value={stopReason}
                    onChange={(event) => setStopReason(event.target.value)}
                    placeholder="例如：发现测试动作触及生产订单写接口"
                  />
                </div>
                <AlertDialogFooter>
                  <AlertDialogCancel disabled={emergencyBusy}>取消</AlertDialogCancel>
                  <AlertDialogAction
                    disabled={emergencyBusy || !stopReason.trim()}
                    onClick={(event) => {
                      event.preventDefault();
                      void emergencyStop();
                    }}
                  >
                    {emergencyBusy && <Spinner data-icon="inline-start" />}
                    确认停止
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          )}
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {task.goal_status ? (
            <StatusBadge domain="goalStatus" value={task.goal_status} className="hidden sm:inline-flex" />
          ) : null}
          {task.finish_reason ? (
            <StatusBadge domain="finishReason" value={task.finish_reason} className="hidden sm:inline-flex" />
          ) : terminal ? (
            <StatusBadge domain="finishReason" value="unknown" className="hidden sm:inline-flex" />
          ) : null}
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>归档任务 #{task.id}？</AlertDialogTitle>
                  <AlertDialogDescription>
                    任务图谱、关联记录、独占资产与流量、工作文件和 LLM
                    历史将压缩到冷存储。归档完成后可在任务列表的“已归档”页还原。
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>取消</AlertDialogCancel>
                  <AlertDialogAction onClick={() => void archiveTask()}>确认归档</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal}>
            {controlIcon}
            {controlLabel}
          </Button>
        </div>
        <p className="truncate text-muted-foreground text-xs">{task.goal}</p>
        {/* Tabs */}
        <div className="no-scrollbar min-w-0 overflow-x-auto">
          <TabsList variant="default" className="min-w-max">
            {TABS.map((t) => (
              <TabsTrigger key={t.value} value={t.value}>
                {t.label}
                {t.value === "intercept" && interceptPendingCount > 0 && (
                  <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 font-semibold text-[10px] text-white leading-none">
                    {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
      </header>
      {task.emergency_stopped && (
        <Alert variant="destructive" className="max-h-48 overflow-y-auto py-2">
          <ShieldAlertIcon />
          <AlertTitle>任务已紧急停止</AlertTitle>
          <AlertDescription>
            <span>
              操作者 {task.emergency_operator || "console"} · 原因：{task.emergency_reason || "未填写"}
            </span>
            {cleanup.length > 0 && (
              <ul className="mt-1 list-disc space-y-0.5 pl-4">
                {cleanup.map((item) => (
                  <li key={`${item.kind}:${item.name}`}>
                    {CHANNEL_KIND_LABEL[item.kind as keyof typeof CHANNEL_KIND_LABEL] ?? item.kind}/{item.name} ·{" "}
                    {CHANNEL_STATE_LABEL[item.state as keyof typeof CHANNEL_STATE_LABEL] ?? item.state}
                    {item.location ? ` · ${item.location}` : ""}
                    {item.owner ? ` · 责任人：${item.owner}` : ""}
                    {item.cleanup_blocked_reason ? ` · 无法清理：${item.cleanup_blocked_reason}` : ""}
                    {item.cleanup_note ? ` · ${item.cleanup_note}` : ""}
                  </li>
                ))}
              </ul>
            )}
            {cleanupIncomplete && (
              <span className="mt-1 block">
                清理清单读取不完整，请人工核对目标侧资源。
                {cleanupError ? `（${cleanupError}）` : ""}
              </span>
            )}
          </AlertDescription>
        </Alert>
      )}

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="sessions" className="mt-0">
          <SessionsTab taskId={id} />
        </TabsContent>
        <TabsContent value="overview" className="mt-0">
          <OverviewTab taskId={id} />
        </TabsContent>
        <TabsContent value="boundary" className="mt-0">
          <BoundaryTab taskId={id} />
        </TabsContent>
        <TabsContent value="graph" className="mt-0">
          <GraphTab taskId={id} />
        </TabsContent>
        <TabsContent value="intelligence" className="mt-0">
          <IntelligenceTab taskId={id} />
        </TabsContent>
        <TabsContent value="broadcast" className="mt-0">
          <BroadcastTab taskId={id} />
        </TabsContent>
        <TabsContent value="findings" className="mt-0">
          <FindingsTab taskId={id} />
        </TabsContent>
        <TabsContent value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent value="coverage" className="mt-0">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent value="cyberspace" className="mt-0">
          <CyberspaceTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent value="report" className="mt-0">
          <ReportTab taskId={id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
