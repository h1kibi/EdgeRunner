"use client";

import * as React from "react";

import {
  ArrowUpIcon,
  Bot,
  CircleAlertIcon,
  DownloadIcon,
  PlusIcon,
  RadarIcon,
  RefreshCwIcon,
  Square,
} from "lucide-react";
import { toast } from "sonner";

import { PanelTitle } from "@/components/panel-title";
import { Transcript } from "@/components/transcript";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { shouldSubmitOnKey, useChatSendMode } from "@/lib/chat-send-mode";
import type { Activity, Conversation, CyberMapExport, CyberMapStandaloneStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const CYBERMAP_AGENT_KEY = "cybermap";
const HISTORY_LIMIT = 200;
const EXPORT_POLL_MS = 3000;

const PROMPT_SUGGESTIONS = [
  "收集 example.com 的对外资产，按主机和端口整理，并导出为 CSV 文件。",
  "查询公网暴露的 Redis 服务，先做小范围试查并提示额度消耗。",
  "查看各测绘引擎的账号额度和可用字段。",
  "对 8.8.8.8 做多引擎主机画像，汇总开放服务、证书和归属信息。",
];

function formatDateTime(raw: string): string {
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) return raw;
  return date.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function exportStatusLabel(status: string): string {
  switch (status) {
    case "pending":
      return "等待中";
    case "running":
      return "生成中";
    case "completed":
      return "已完成";
    case "failed":
      return "失败";
    default:
      return status || "未知";
  }
}

function cyberMapStatusLabel(status: CyberMapStandaloneStatus | null): string {
  if (status == null) return "检查服务";
  return status.configured ? "CyberMap 已连接" : "CyberMap 未配置";
}

function exportStatusClass(status: string): string {
  switch (status) {
    case "completed":
      return "border-emerald-500/40 text-emerald-600 dark:text-emerald-400";
    case "failed":
      return "border-destructive/50 text-destructive";
    case "running":
      return "border-blue-500/40 text-blue-600 dark:text-blue-400";
    default:
      return "";
  }
}

function DraftState({ onPick }: { onPick: (text: string) => void }) {
  return (
    <div className="flex min-h-[360px] flex-col items-center justify-center gap-4 px-4 py-8 text-center">
      <div className="flex size-12 items-center justify-center rounded-full bg-primary/10">
        <RadarIcon className="size-6 text-primary" />
      </div>
      <div className="space-y-1">
        <div className="font-medium text-sm">让 CyberMap 帮你测绘互联网资产</div>
        <p className="mx-auto max-w-lg text-muted-foreground text-xs leading-relaxed">
          输入目标、产品或查询意图。CyberMap 会选择合适的引擎，调用外部 CyberMap
          服务执行被动查询，整理结果，并在需要时导出资产列表。
        </p>
      </div>
      <div className="grid w-full max-w-2xl gap-2 sm:grid-cols-2">
        {PROMPT_SUGGESTIONS.map((prompt) => (
          <button
            key={prompt}
            type="button"
            className="rounded-md border bg-muted/20 px-3 py-2.5 text-left text-xs leading-relaxed transition-colors hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            onClick={() => onPick(prompt)}
          >
            {prompt}
          </button>
        ))}
      </div>
    </div>
  );
}

export default function CyberspacePage() {
  const sendMode = useChatSendMode();
  const [status, setStatus] = React.useState<CyberMapStandaloneStatus | null>(null);
  const [convs, setConvs] = React.useState<Conversation[]>([]);
  const [convsLoading, setConvsLoading] = React.useState(true);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);

  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [historyLoading, setHistoryLoading] = React.useState(false);
  const [running, setRunning] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const cursorRef = React.useRef(0);
  const earliestRef = React.useRef(0);

  const [input, setInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);

  const [exportsOpen, setExportsOpen] = React.useState(false);
  const [exportsList, setExportsList] = React.useState<CyberMapExport[]>([]);
  const [exportsLoading, setExportsLoading] = React.useState(false);
  const [downloadingId, setDownloadingId] = React.useState<string | null>(null);

  const selected = React.useMemo(
    () => convs.find((conversation) => conversation.id === selectedId) ?? null,
    [convs, selectedId],
  );

  const reloadConvs = React.useCallback(async (selectFirst = false) => {
    try {
      const items = (await api.conversations()).filter((conversation) => conversation.agent_key === CYBERMAP_AGENT_KEY);
      setConvs(items);
      setSelectedId((current) => {
        if (current != null && items.some((item) => item.id === current)) return current;
        if (selectFirst && items.length > 0) return items[0].id;
        return current;
      });
    } catch (e) {
      toast.error(`读取测绘会话失败：${(e as Error).message}`);
    } finally {
      setConvsLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void reloadConvs(true);
    api
      .cybermapStatus()
      .then(setStatus)
      .catch(() => undefined);
  }, [reloadConvs]);

  React.useEffect(() => {
    if (selectedId == null) {
      setMessages([]);
      setRunning(false);
      setHistoryLoading(false);
      setHasMore(false);
      cursorRef.current = 0;
      earliestRef.current = 0;
      return;
    }
    let alive = true;
    setHistoryLoading(true);
    setMessages([]);
    setHasMore(false);
    setRunning(false);
    cursorRef.current = 0;
    earliestRef.current = 0;
    api
      .conversationHistory(selectedId, 0, HISTORY_LIMIT)
      .then((result) => {
        if (!alive) return;
        if (result.items.length > 0) {
          setMessages(result.items);
          cursorRef.current = Math.max(cursorRef.current, result.cursor);
          earliestRef.current = result.items[0].seq;
        }
        setHasMore(result.hasMore);
        setRunning((current) => current || result.running);
      })
      .catch((e) => {
        if (alive) toast.error(`读取会话记录失败：${(e as Error).message}`);
      })
      .finally(() => {
        if (alive) setHistoryLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [selectedId]);

  React.useEffect(() => {
    if (selectedId == null || !running) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      let keepPolling = true;
      try {
        const result = await api.conversationMessages(selectedId, cursorRef.current);
        if (!alive) return;
        if (result.items.length > 0) {
          setMessages((prev) => mergeActivities(prev, result.items));
        }
        cursorRef.current = Math.max(cursorRef.current, result.cursor);
        keepPolling = result.running;
        setRunning(result.running);
        if (!result.running) void reloadConvs(false);
      } catch {
        // Keep polling on transient network failures.
      } finally {
        if (alive && keepPolling) {
          timer = setTimeout(() => void tick(), 1000);
        }
      }
    };
    void tick();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [selectedId, running, reloadConvs]);

  const fetchDetail = React.useCallback(
    (seq: number) => (selectedId == null ? Promise.resolve("") : api.conversationMsgDetail(selectedId, seq)),
    [selectedId],
  );

  const loadExports = React.useCallback(async (showLoading = true) => {
    if (showLoading) setExportsLoading(true);
    try {
      const result = await api.cybermapExports();
      setExportsList(result.items);
    } catch (e) {
      if (showLoading) toast.error(`读取导出记录失败：${(e as Error).message}`);
    } finally {
      if (showLoading) setExportsLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (!exportsOpen) return;
    void loadExports(true);
    const timer = setInterval(() => void loadExports(false), EXPORT_POLL_MS);
    return () => clearInterval(timer);
  }, [exportsOpen, loadExports]);

  async function sendMessage(promptText?: string) {
    const raw = (promptText ?? input).trim();
    if (!raw || sending || running) return;
    setSending(true);
    if (!promptText) setInput("");
    try {
      let conversation = selected;
      if (!conversation) {
        const created = await api.createConversation(CYBERMAP_AGENT_KEY, "", null);
        setConvs((prev) => [created, ...prev.filter((item) => item.id !== created.id)]);
        setSelectedId(created.id);
        conversation = created;
      }
      await api.sendConversationMessage(conversation.id, raw);
      setRunning(true);
    } catch (e) {
      toast.error(`发送失败：${(e as Error).message}`);
      if (!promptText) setInput(raw);
    } finally {
      setSending(false);
    }
  }

  async function stop() {
    if (selectedId == null || stopping) return;
    setStopping(true);
    try {
      await api.stopConversation(selectedId);
    } catch (e) {
      toast.error(`停止失败：${(e as Error).message}`);
    } finally {
      setStopping(false);
    }
  }

  async function loadEarlier() {
    if (selectedId == null || loadingMore || !hasMore) return;
    setLoadingMore(true);
    try {
      const result = await api.conversationHistory(selectedId, earliestRef.current, HISTORY_LIMIT);
      if (result.items.length > 0) {
        setMessages((prev) => mergeActivities(result.items, prev));
        earliestRef.current = result.items[0].seq;
      }
      setHasMore(result.hasMore);
    } catch (e) {
      toast.error(`加载更早消息失败：${(e as Error).message}`);
    } finally {
      setLoadingMore(false);
    }
  }

  async function downloadExport(item: CyberMapExport) {
    setDownloadingId(item.job_id);
    try {
      const { blob, filename } = await api.cybermapDownloadExport(item.job_id);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast.success(`已下载 ${filename}`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDownloadingId(null);
    }
  }

  function startNewChat() {
    setSelectedId(null);
    setMessages([]);
    setRunning(false);
    setInput("");
  }

  function onComposerKeyDown(event: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!shouldSubmitOnKey(event, sendMode)) return;
    event.preventDefault();
    void sendMessage();
  }

  const activeExports = exportsList.filter((item) => item.status === "pending" || item.status === "running").length;

  let conversationList: React.ReactNode;
  if (convsLoading) {
    conversationList = (
      <>
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-12 w-full" />
      </>
    );
  } else if (convs.length === 0) {
    conversationList = <p className="px-2 py-6 text-center text-muted-foreground text-xs">暂无测绘会话</p>;
  } else {
    conversationList = convs.map((conversation) => (
      <button
        key={conversation.id}
        type="button"
        className={cn(
          "flex w-full flex-col gap-0.5 rounded-md px-2 py-2 text-left transition-colors hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          selectedId === conversation.id ? "bg-muted text-foreground" : "text-muted-foreground",
        )}
        onClick={() => {
          setSelectedId(conversation.id);
          setInput("");
        }}
      >
        <span className="flex items-center gap-1.5 truncate font-medium text-sm">
          {conversation.running ? <span className="size-1.5 shrink-0 rounded-full bg-primary" /> : null}
          <span className="truncate">{conversation.title || "新对话"}</span>
        </span>
        <span className="text-[11px] text-muted-foreground">{formatDateTime(conversation.updated_at)}</span>
      </button>
    ));
  }

  let conversationBody: React.ReactNode;
  if (selectedId != null && historyLoading && messages.length === 0) {
    conversationBody = (
      <div className="flex items-center justify-center gap-2 py-20 text-muted-foreground text-sm">
        <Spinner />
        加载会话记录…
      </div>
    );
  } else if (messages.length === 0 && !running) {
    conversationBody = <DraftState onPick={setInput} />;
  } else {
    conversationBody = (
      <>
        {hasMore ? (
          <div className="pb-2 text-center">
            <Button variant="ghost" size="sm" onClick={() => void loadEarlier()} disabled={loadingMore}>
              {loadingMore ? "加载中…" : "加载更早消息"}
            </Button>
          </div>
        ) : null}
        <Transcript activity={messages} live={running} chat fetchDetail={fetchDetail} />
      </>
    );
  }

  let exportsContent: React.ReactNode;
  if (exportsLoading && exportsList.length === 0) {
    exportsContent = (
      <>
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-24 w-full" />
      </>
    );
  } else if (exportsList.length === 0) {
    exportsContent = (
      <div className="rounded-lg border border-dashed px-4 py-12 text-center text-muted-foreground text-sm">
        暂无导出任务。在对话中让 CyberMap 导出资产列表后，任务会显示在这里。
      </div>
    );
  } else {
    exportsContent = exportsList.map((item) => {
      const active = item.status === "pending" || item.status === "running";
      return (
        <div key={item.job_id} className="rounded-lg border p-3">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="outline">{item.engine.toUpperCase()}</Badge>
                <Badge variant="secondary">{item.format.toUpperCase()}</Badge>
                <Badge variant="outline" className={exportStatusClass(item.status)}>
                  {exportStatusLabel(item.status)}
                </Badge>
                {active ? <Spinner /> : null}
              </div>
              <div className="break-all font-mono text-xs">{item.query}</div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground text-xs">
                {item.filename ? <span>{item.filename}</span> : null}
                {item.record_count > 0 ? <span>{item.record_count.toLocaleString()} 条</span> : null}
                <span>{formatDateTime(item.created_at)}</span>
              </div>
              {item.error ? <div className="break-words text-destructive text-xs">{item.error}</div> : null}
            </div>
            {item.status === "completed" ? (
              <Button
                size="sm"
                variant="outline"
                disabled={downloadingId === item.job_id}
                onClick={() => void downloadExport(item)}
              >
                {downloadingId === item.job_id ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <DownloadIcon data-icon="inline-start" />
                )}
                {downloadingId === item.job_id ? "下载中" : "下载"}
              </Button>
            ) : null}
          </div>
        </div>
      );
    });
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2">
          <RadarIcon className="size-5 shrink-0 text-muted-foreground" />
          <PanelTitle module="cyberspace" />
          <Badge variant={status?.configured ? "secondary" : "outline"} className="shrink-0">
            {cyberMapStatusLabel(status)}
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={selectedId != null ? String(selectedId) : "new"}
            onValueChange={(value) => {
              if (value === "new") {
                startNewChat();
                return;
              }
              const id = Number(value);
              if (!Number.isFinite(id)) return;
              setSelectedId(id);
              setInput("");
            }}
          >
            <SelectTrigger size="sm" className="w-36 md:hidden" aria-label="切换测绘会话">
              <SelectValue placeholder="测绘会话" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="new">新对话</SelectItem>
              {convs.map((conversation) => (
                <SelectItem key={conversation.id} value={String(conversation.id)}>
                  {conversation.title || "新对话"}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" onClick={() => setExportsOpen(true)}>
            <DownloadIcon data-icon="inline-start" />
            导出记录
            {exportsList.length > 0 ? ` (${exportsList.length})` : ""}
          </Button>
          <Button variant="outline" size="sm" onClick={startNewChat}>
            <PlusIcon data-icon="inline-start" />
            新对话
          </Button>
        </div>
      </div>

      {status && !status.configured ? (
        <Alert>
          <CircleAlertIcon />
          <AlertTitle>CyberMap 服务未配置</AlertTitle>
          <AlertDescription>
            在「边缘行者」中找到 <code className="rounded bg-muted px-1 py-0.5">CyberMap</code>{" "}
            Agent，进入配置页填写服务地址与 Token 后保存即可立即生效。也可以使用{" "}
            <code className="rounded bg-muted px-1 py-0.5">config.json</code> 的{" "}
            <code className="rounded bg-muted px-1 py-0.5">cybermap.base_url</code> /{" "}
            <code className="rounded bg-muted px-1 py-0.5">cybermap.token</code>，或环境变量{" "}
            <code className="rounded bg-muted px-1 py-0.5">CYBERMAP_BASE_URL</code> /{" "}
            <code className="rounded bg-muted px-1 py-0.5">CYBERMAP_SERVICE_TOKEN</code>。未配置时 agent
            仍可对话，但无法发起测绘查询。
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="flex min-h-0 flex-1 gap-3">
        <aside className="hidden min-h-0 w-56 shrink-0 flex-col overflow-hidden rounded-lg border bg-card md:flex">
          <div className="flex items-center justify-between border-b px-3 py-2.5">
            <span className="font-medium text-sm">测绘会话</span>
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="新建测绘会话"
              title="新对话"
              onClick={startNewChat}
            >
              <PlusIcon />
            </Button>
          </div>
          <ScrollArea type="auto" className="[&_[data-slot=scroll-area-viewport]>div]:block! min-h-0 flex-1">
            <div className="flex flex-col gap-0.5 p-2">{conversationList}</div>
          </ScrollArea>
        </aside>

        <section className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden rounded-lg border bg-card">
          <div className="flex min-w-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
            <Bot className="size-4 shrink-0 text-muted-foreground" />
            <span className="font-medium text-sm">CyberMap</span>
            <span className="hidden truncate text-muted-foreground text-xs sm:inline">
              独立网络空间测绘 agent · 被动资产发现 / 画像 / 统计 / 导出
            </span>
            {running ? (
              <Badge variant="secondary" className="shrink-0">
                实时
              </Badge>
            ) : null}
            {selected ? (
              <span className="ml-auto min-w-0 max-w-52 truncate text-muted-foreground text-xs">
                {selected.title || "新对话"}
              </span>
            ) : null}
          </div>

          <ScrollArea type="auto" className="[&_[data-slot=scroll-area-viewport]>div]:block! min-h-0 min-w-0 flex-1">
            <div className="min-w-0 max-w-full px-4 py-3">{conversationBody}</div>
          </ScrollArea>

          <div className="border-t p-3">
            <Textarea
              value={input}
              onChange={(event) => setInput(event.target.value)}
              rows={2}
              className="min-h-16 resize-none"
              placeholder="输入测绘需求，例如：收集 example.com 的对外资产并导出 CSV。"
              disabled={sending || running}
              onKeyDown={onComposerKeyDown}
            />
            <div className="mt-2 flex items-center justify-between gap-2">
              <span className="text-[11px] text-muted-foreground">Enter 发送 · Shift+Enter 换行</span>
              {running ? (
                <Button size="sm" variant="destructive" onClick={() => void stop()} disabled={stopping}>
                  <Square data-icon="inline-start" />
                  {stopping ? "停止中" : "停止"}
                </Button>
              ) : (
                <Button size="sm" onClick={() => void sendMessage()} disabled={sending || !input.trim()}>
                  <ArrowUpIcon data-icon="inline-start" />
                  {sending ? "发送中" : "发送"}
                </Button>
              )}
            </div>
          </div>
        </section>
      </div>

      <Sheet open={exportsOpen} onOpenChange={setExportsOpen}>
        <SheetContent className="w-full data-[side=right]:sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle>导出记录</SheetTitle>
            <SheetDescription>
              CyberMap agent 提交的导出任务。完成后可在此下载资产列表；任务由外部 CyberMap 服务异步生成。
            </SheetDescription>
          </SheetHeader>
          <div className="flex items-center justify-between gap-2 px-4">
            <span className="text-muted-foreground text-xs">
              共 {exportsList.length} 个任务{activeExports > 0 ? ` · ${activeExports} 个处理中` : ""}
            </span>
            <Button variant="ghost" size="sm" onClick={() => void loadExports(true)} disabled={exportsLoading}>
              <RefreshCwIcon data-icon="inline-start" className={exportsLoading ? "animate-spin" : undefined} />
              刷新
            </Button>
          </div>
          <ScrollArea type="auto" className="[&_[data-slot=scroll-area-viewport]>div]:block! min-h-0 flex-1">
            <div className="flex flex-col gap-2 px-4 pb-4">{exportsContent}</div>
          </ScrollArea>
        </SheetContent>
      </Sheet>
    </div>
  );
}
