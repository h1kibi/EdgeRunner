"use client";

import * as React from "react";

import { ActivityIcon, CheckIcon, NetworkIcon, PencilIcon, PlusIcon, PowerIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { ProxyPoolEntry, ProxyPoolPayload, ProxyPoolSettings } from "@/lib/types";

function healthBadge(health: string) {
  if (health === "healthy") {
    return (
      <Badge variant="outline" className="text-emerald-600">
        健康
      </Badge>
    );
  }
  if (health === "unhealthy-cooling") {
    return <Badge variant="destructive">冷却中</Badge>;
  }
  return <Badge variant="secondary">未知</Badge>;
}

function formatTime(sec: number) {
  if (!sec) return "";
  return new Date(sec * 1000).toLocaleString();
}

type SettingsDraft = {
  probe_url: string;
  rotate_timed_enabled: boolean;
  rotate_interval_seconds: string;
  rotate_on_failure: boolean;
  rotate_strategy: "sequential" | "random";
  health_fail_threshold: string;
  health_cooldown_seconds: string;
  health_check_interval_seconds: string;
};

function settingsDraftFrom(s: Partial<ProxyPoolSettings>): SettingsDraft {
  return {
    probe_url: s.probe_url ?? "",
    rotate_timed_enabled: !!s.rotate_timed_enabled,
    rotate_interval_seconds: String(s.rotate_interval_seconds ?? 300),
    rotate_on_failure: !!s.rotate_on_failure,
    rotate_strategy: s.rotate_strategy === "random" ? "random" : "sequential",
    health_fail_threshold: String(s.health_fail_threshold ?? 3),
    health_cooldown_seconds: String(s.health_cooldown_seconds ?? 60),
    health_check_interval_seconds: String(s.health_check_interval_seconds ?? 30),
  };
}

export function ProxyPoolCard() {
  const [pool, setPool] = React.useState<ProxyPoolPayload | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [busyId, setBusyId] = React.useState<number | null>(null);
  const [newName, setNewName] = React.useState("");
  const [newUrl, setNewUrl] = React.useState("");
  const [editingId, setEditingId] = React.useState<number | null>(null);
  const [editName, setEditName] = React.useState("");
  const [editUrl, setEditUrl] = React.useState("");
  const [draft, setDraft] = React.useState<SettingsDraft>(() => settingsDraftFrom({}));

  const applyPool = React.useCallback((p: ProxyPoolPayload, resetSettings = false) => {
    setPool(p);
    if (resetSettings) setDraft(settingsDraftFrom(p.settings));
  }, []);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .proxyPool()
      .then((p) => applyPool(p, true))
      .catch((e) => toast.error(`加载代理池失败：${(e as Error).message}`))
      .finally(() => setLoading(false));
  }, [applyPool]);

  React.useEffect(() => {
    load();
  }, [load]);

  const addEntry = () => {
    const url = newUrl.trim();
    if (!url) {
      toast.error("请输入代理地址");
      return;
    }
    setBusy(true);
    api
      .proxyPoolCreateEntry({ name: newName.trim(), url, enabled: true })
      .then((p) => {
        applyPool(p);
        setNewName("");
        setNewUrl("");
        toast.success("已添加代理条目");
      })
      .catch((e) => toast.error(`添加失败：${(e as Error).message}`))
      .finally(() => setBusy(false));
  };

  const startEdit = (entry: ProxyPoolEntry) => {
    setEditingId(entry.id);
    setEditName(entry.name);
    setEditUrl("");
  };

  const saveEdit = (entry: ProxyPoolEntry) => {
    const patch: { name?: string; url?: string } = {};
    if (editName.trim() !== entry.name) patch.name = editName.trim();
    if (editUrl.trim() !== "") patch.url = editUrl.trim();
    if (Object.keys(patch).length === 0) {
      setEditingId(null);
      return;
    }
    setBusyId(entry.id);
    api
      .proxyPoolUpdateEntry(entry.id, patch)
      .then((p) => {
        applyPool(p);
        setEditingId(null);
        toast.success("已保存条目");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setBusyId(null));
  };

  const toggleEntry = (entry: ProxyPoolEntry, enabled: boolean) => {
    setBusyId(entry.id);
    api
      .proxyPoolUpdateEntry(entry.id, { enabled })
      .then((p) => {
        applyPool(p);
        toast.success(enabled ? "已启用条目" : "已禁用条目");
      })
      .catch((e) => toast.error(`操作失败：${(e as Error).message}`))
      .finally(() => setBusyId(null));
  };

  const removeEntry = (entry: ProxyPoolEntry) => {
    if (!window.confirm(`删除代理条目「${entry.name}」？`)) return;
    setBusyId(entry.id);
    api
      .proxyPoolDeleteEntry(entry.id)
      .then((p) => {
        applyPool(p);
        toast.success("已删除条目");
      })
      .catch((e) => toast.error(`删除失败：${(e as Error).message}`))
      .finally(() => setBusyId(null));
  };

  const activateEntry = (entry: ProxyPoolEntry) => {
    setBusyId(entry.id);
    api
      .proxyPoolActivateEntry(entry.id)
      .then((p) => {
        applyPool(p);
        toast.success(`已激活「${entry.name}」`);
      })
      .catch((e) => toast.error(`激活失败：${(e as Error).message}`))
      .finally(() => setBusyId(null));
  };

  const testEntry = (entry: ProxyPoolEntry) => {
    setBusyId(entry.id);
    api
      .proxyPoolTestEntry(entry.id, draft.probe_url.trim() || undefined)
      .then((r) => {
        if (r.ok) {
          toast.success(`测试成功 · ${r.latency_ms} ms${r.exit_ip ? ` · 出口 IP ${r.exit_ip}` : ""}`);
        } else {
          toast.error(`测试失败：${r.error || "未知错误"}`);
        }
        return api.proxyPool().then(applyPool);
      })
      .catch((e) => toast.error(`测试失败：${(e as Error).message}`))
      .finally(() => setBusyId(null));
  };

  const saveSettings = () => {
    const interval = Number(draft.rotate_interval_seconds);
    const threshold = Number(draft.health_fail_threshold);
    const cooldown = Number(draft.health_cooldown_seconds);
    const checkInterval = Number(draft.health_check_interval_seconds);
    if (![interval, threshold, cooldown, checkInterval].every((n) => Number.isInteger(n) && n > 0)) {
      toast.error("轮换间隔、失败阈值、冷却时间和检查间隔必须大于 0");
      return;
    }
    setBusy(true);
    api
      .proxyPoolSetSettings({
        probe_url: draft.probe_url.trim(),
        rotate_timed_enabled: draft.rotate_timed_enabled,
        rotate_interval_seconds: interval,
        rotate_on_failure: draft.rotate_on_failure,
        rotate_strategy: draft.rotate_strategy,
        health_fail_threshold: threshold,
        health_cooldown_seconds: cooldown,
        health_check_interval_seconds: checkInterval,
      })
      .then((p) => {
        applyPool(p, true);
        toast.success("已保存代理池设置");
      })
      .catch((e) => toast.error(`保存失败：${(e as Error).message}`))
      .finally(() => setBusy(false));
  };

  const entries = pool?.entries ?? [];
  const switches = pool?.switches ?? [];
  const pausedTasks = pool?.paused_task_ids ?? [];

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <NetworkIcon className="size-4" />
          代理池
        </CardTitle>
        <CardDescription>
          多条上游代理按健康状态轮换。存在激活条目时优先于全局代理；当前生效条目不可用时暂停运行中任务，恢复健康或切换条目后仅继续由代理池暂停的任务。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">当前生效代理</span>
          <code className="rounded bg-muted px-2 py-0.5 text-xs">{pool?.effective_proxy || "直连"}</code>
          {pool && pool.status === "ok" && (
            <Badge variant="outline" className="text-emerald-600">
              可用 {pool.available_count}
            </Badge>
          )}
          {pool && pool.status === "degraded" && <Badge variant="destructive">无可用条目</Badge>}
          {pool && pool.status === "no_entries" && <Badge variant="secondary">未启用条目</Badge>}
          {pausedTasks.length > 0 && <Badge variant="destructive">已暂停 {pausedTasks.length} 个任务</Badge>}
          {pool?.fallback_proxy && (
            <span className="text-muted-foreground text-xs">回退代理：{pool.fallback_proxy}</span>
          )}
        </div>

        <div className="overflow-hidden rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>名称</TableHead>
                <TableHead>地址</TableHead>
                <TableHead>健康状态</TableHead>
                <TableHead>最近探测</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {entries.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-muted-foreground">
                    {loading ? "加载中…" : "暂无代理条目"}
                  </TableCell>
                </TableRow>
              ) : (
                entries.map((entry) => {
                  const isActive = pool?.active_id === entry.id;
                  const isEditing = editingId === entry.id;
                  const rowBusy = busyId === entry.id;
                  return (
                    <TableRow key={entry.id}>
                      <TableCell className="align-top">
                        {isEditing ? (
                          <Input
                            value={editName}
                            onChange={(e) => setEditName(e.target.value)}
                            className="h-8 w-32"
                            placeholder="名称"
                          />
                        ) : (
                          <div className="flex items-center gap-1.5">
                            <span className="font-medium">{entry.name}</span>
                            {isActive && <Badge variant="default">当前</Badge>}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="max-w-64 align-top">
                        {isEditing ? (
                          <Input
                            value={editUrl}
                            onChange={(e) => setEditUrl(e.target.value)}
                            className="h-8"
                            placeholder="留空则保持原地址"
                          />
                        ) : (
                          <div className="break-all font-mono text-xs">{entry.url}</div>
                        )}
                      </TableCell>
                      <TableCell className="align-top">
                        <div className="flex flex-col gap-1">
                          {healthBadge(entry.health)}
                          {entry.last_error && (
                            <span className="text-red-500 text-xs" title={entry.last_error}>
                              {entry.last_error}
                            </span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="align-top text-xs">
                        <div className="flex flex-col gap-0.5">
                          <span>
                            {entry.last_checked_at
                              ? `${entry.latency_ms} ms${entry.exit_ip ? ` · ${entry.exit_ip}` : ""}`
                              : "尚未探测"}
                          </span>
                          {entry.last_checked_at > 0 && (
                            <span className="text-muted-foreground">{formatTime(entry.last_checked_at)}</span>
                          )}
                          {entry.consecutive_failures > 0 && (
                            <span className="text-muted-foreground">连续失败 {entry.consecutive_failures}</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="align-top">
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          <Switch
                            checked={entry.enabled}
                            disabled={rowBusy}
                            onCheckedChange={(v) => toggleEntry(entry, v)}
                          />
                          {isEditing ? (
                            <>
                              <Button size="sm" variant="ghost" disabled={rowBusy} onClick={() => saveEdit(entry)}>
                                <CheckIcon className="size-4" />
                              </Button>
                              <Button size="sm" variant="ghost" disabled={rowBusy} onClick={() => setEditingId(null)}>
                                <XIcon className="size-4" />
                              </Button>
                            </>
                          ) : (
                            <>
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={rowBusy || !entry.enabled || isActive}
                                onClick={() => activateEntry(entry)}
                              >
                                <PowerIcon className="size-3.5" />
                                激活
                              </Button>
                              <Button size="sm" variant="outline" disabled={rowBusy} onClick={() => testEntry(entry)}>
                                <ActivityIcon className="size-3.5" />
                                测试
                              </Button>
                              <Button size="sm" variant="ghost" disabled={rowBusy} onClick={() => startEdit(entry)}>
                                <PencilIcon className="size-3.5" />
                              </Button>
                              <Button size="sm" variant="ghost" disabled={rowBusy} onClick={() => removeEntry(entry)}>
                                <Trash2Icon className="size-3.5" />
                              </Button>
                            </>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </div>

        <div className="flex flex-col gap-2 rounded-md border border-border/60 p-3">
          <Label className="text-muted-foreground text-xs">新增条目</Label>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              className="sm:w-48"
              placeholder="名称（可选）"
              value={newName}
              disabled={loading || busy}
              onChange={(e) => setNewName(e.target.value)}
            />
            <Input
              autoComplete="off"
              placeholder="http://host:port 或 socks5://user:pass@host:port"
              value={newUrl}
              disabled={loading || busy}
              onChange={(e) => setNewUrl(e.target.value)}
            />
            <Button type="button" onClick={addEntry} disabled={loading || busy}>
              <PlusIcon className="size-4" />
              添加
            </Button>
          </div>
        </div>

        <div className="flex flex-col gap-3 rounded-md border border-border/60 p-3">
          <Label className="text-muted-foreground text-xs">探测与轮换</Label>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="grid gap-1 sm:col-span-2">
              <Label htmlFor="pool-probe-url" className="text-muted-foreground text-xs">
                探测地址（http/https，留空则不自动探测，手动测试时需填写）
              </Label>
              <Input
                id="pool-probe-url"
                autoComplete="off"
                placeholder="https://example.com/ip"
                value={draft.probe_url}
                disabled={loading || busy}
                onChange={(e) => setDraft({ ...draft, probe_url: e.target.value })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="pool-check-interval" className="text-muted-foreground text-xs">
                健康检查间隔（秒）
              </Label>
              <Input
                id="pool-check-interval"
                type="number"
                min={1}
                value={draft.health_check_interval_seconds}
                disabled={loading || busy}
                onChange={(e) => setDraft({ ...draft, health_check_interval_seconds: e.target.value })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="pool-fail-threshold" className="text-muted-foreground text-xs">
                连续失败阈值
              </Label>
              <Input
                id="pool-fail-threshold"
                type="number"
                min={1}
                value={draft.health_fail_threshold}
                disabled={loading || busy}
                onChange={(e) => setDraft({ ...draft, health_fail_threshold: e.target.value })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="pool-cooldown" className="text-muted-foreground text-xs">
                冷却时间（秒）
              </Label>
              <Input
                id="pool-cooldown"
                type="number"
                min={1}
                value={draft.health_cooldown_seconds}
                disabled={loading || busy}
                onChange={(e) => setDraft({ ...draft, health_cooldown_seconds: e.target.value })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="pool-strategy" className="text-muted-foreground text-xs">
                轮换策略
              </Label>
              <Select
                value={draft.rotate_strategy}
                disabled={loading || busy}
                onValueChange={(v) => setDraft({ ...draft, rotate_strategy: v as "sequential" | "random" })}
              >
                <SelectTrigger id="pool-strategy">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="sequential">顺序</SelectItem>
                  <SelectItem value="random">随机</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center justify-between gap-3">
              <Label htmlFor="pool-rotate-timed" className="font-normal text-muted-foreground text-sm">
                定时轮换
              </Label>
              <Switch
                id="pool-rotate-timed"
                checked={draft.rotate_timed_enabled}
                disabled={loading || busy}
                onCheckedChange={(v) => setDraft({ ...draft, rotate_timed_enabled: v })}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="pool-rotate-interval" className="text-muted-foreground text-xs">
                轮换间隔（秒）
              </Label>
              <Input
                id="pool-rotate-interval"
                type="number"
                min={1}
                value={draft.rotate_interval_seconds}
                disabled={loading || busy || !draft.rotate_timed_enabled}
                onChange={(e) => setDraft({ ...draft, rotate_interval_seconds: e.target.value })}
              />
            </div>
            <div className="flex items-center justify-between gap-3">
              <Label htmlFor="pool-rotate-failure" className="font-normal text-muted-foreground text-sm">
                当前代理故障时自动轮换
              </Label>
              <Switch
                id="pool-rotate-failure"
                checked={draft.rotate_on_failure}
                disabled={loading || busy}
                onCheckedChange={(v) => setDraft({ ...draft, rotate_on_failure: v })}
              />
            </div>
          </div>
          <div>
            <Button type="button" onClick={saveSettings} disabled={loading || busy}>
              保存代理池设置
            </Button>
          </div>
        </div>

        {switches.length > 0 && (
          <div className="flex flex-col gap-1">
            <span className="text-muted-foreground text-xs">最近切换记录</span>
            <div className="flex max-h-32 flex-col gap-1 overflow-y-auto rounded-md border border-border/60 p-2 text-xs">
              {[...switches]
                .reverse()
                .slice(0, 8)
                .map((sw) => (
                  <div
                    key={`${sw.at}-${sw.reason}-${sw.from_id ?? "none"}-${sw.to_id ?? sw.to_url ?? "fallback"}`}
                    className="flex flex-wrap gap-2"
                  >
                    <span className="text-muted-foreground tabular-nums">{sw.at ? formatTime(sw.at) : ""}</span>
                    <span>
                      {sw.from_name || "无"} → {sw.to_name || sw.to_url || "全局代理/直连"}
                    </span>
                    <span className="text-muted-foreground">{sw.detail || sw.reason}</span>
                  </div>
                ))}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
