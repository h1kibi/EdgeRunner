"use client";

import * as React from "react";

import { CheckIcon, ClipboardListIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import { CHANNEL_KIND_LABEL, CHANNEL_KINDS, CHANNEL_STATE_LABEL, CHANNEL_STATE_VARIANT } from "@/lib/task-channel";
import type { TaskChannel, TaskChannelKind, TaskChannelsResponse } from "@/lib/types";

import { CHANNEL_PAGE_SIZE } from "./constants";

type CleanupDraft = {
  channel: TaskChannel;
  note: string;
  owner: string;
  blockedReason: string;
  reason: string;
};

interface BoundaryCleanupCardProps {
  taskId: string;
  channels: TaskChannelsResponse | null;
  offset: number;
  loading: boolean;
  onPageChange: (offset: number) => void;
  onLedgerRefresh: (offset: number) => Promise<void>;
}

export function BoundaryCleanupCard({
  taskId,
  channels,
  offset,
  loading,
  onPageChange,
  onLedgerRefresh,
}: BoundaryCleanupCardProps) {
  const [cleanupDraft, setCleanupDraft] = React.useState<CleanupDraft | null>(null);
  const [cleanupBusy, setCleanupBusy] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);

  const [newKind, setNewKind] = React.useState<TaskChannelKind>("account");
  const [newName, setNewName] = React.useState("");
  const [newLocation, setNewLocation] = React.useState("");
  const [newNote, setNewNote] = React.useState("");
  const [newOwner, setNewOwner] = React.useState("");
  const [newBlockedReason, setNewBlockedReason] = React.useState("");
  const [newCleanupRequired, setNewCleanupRequired] = React.useState(true);
  const [newReason, setNewReason] = React.useState("");
  const [adding, setAdding] = React.useState(false);

  const total = channels?.total ?? 0;
  const itemCount = channels?.items.length ?? 0;
  const hasPages = total > CHANNEL_PAGE_SIZE;

  const refresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await onLedgerRefresh(offset);
    } catch (error) {
      toast.error(`台账刷新失败：${error instanceof Error ? error.message : String(error)}`);
    } finally {
      setRefreshing(false);
    }
  };

  const addChannel = async () => {
    if (!newName.trim() || !newReason.trim()) {
      toast.error("请填写资源名称和登记原因");
      return;
    }
    setAdding(true);
    try {
      await api.createTaskChannel(taskId, {
        kind: newKind,
        name: newName.trim(),
        state: newCleanupRequired ? "cleanup_required" : "active",
        location: newLocation.trim(),
        cleanup_required: newCleanupRequired,
        cleanup_note: newNote.trim(),
        owner: newOwner.trim(),
        cleanup_blocked_reason: newBlockedReason.trim(),
        reason: newReason.trim(),
      });
      setNewName("");
      setNewLocation("");
      setNewNote("");
      setNewOwner("");
      setNewBlockedReason("");
      setNewReason("");
      try {
        await onLedgerRefresh(0);
        toast.success("已登记清理资源");
      } catch (error) {
        toast.warning(`已登记清理资源，台账刷新失败：${error instanceof Error ? error.message : String(error)}`);
      }
    } catch (error) {
      toast.error(`登记清理资源失败：${error instanceof Error ? error.message : String(error)}`);
    } finally {
      setAdding(false);
    }
  };

  const markCleaned = async () => {
    if (!cleanupDraft?.reason.trim()) {
      toast.error("请填写清理原因");
      return;
    }
    setCleanupBusy(true);
    try {
      await api.setTaskChannelState(taskId, {
        kind: cleanupDraft.channel.kind,
        name: cleanupDraft.channel.name,
        state: "cleaned",
        note: cleanupDraft.note.trim() || "人工确认目标侧已清理",
        owner: cleanupDraft.owner.trim(),
        cleanup_blocked_reason: cleanupDraft.blockedReason.trim(),
        reason: cleanupDraft.reason.trim(),
      });
      setCleanupDraft(null);
      try {
        await onLedgerRefresh(offset);
        toast.success("已标记为清理完成");
      } catch (error) {
        toast.warning(`已标记为清理完成，台账刷新失败：${error instanceof Error ? error.message : String(error)}`);
      }
    } catch (error) {
      toast.error(`标记清理失败：${error instanceof Error ? error.message : String(error)}`);
    } finally {
      setCleanupBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ClipboardListIcon className="size-4 text-sky-500" /> 清理台账
          <Button
            size="sm"
            variant="ghost"
            className="ml-auto"
            onClick={() => void refresh()}
            disabled={loading || refreshing}
          >
            <RefreshCwIcon className="size-3.5" /> 刷新
          </Button>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-col gap-2">
          {(channels?.items ?? []).length === 0 ? (
            <p className="text-muted-foreground text-sm">暂无清理台账条目。</p>
          ) : (
            (channels?.items ?? []).map((channel) => {
              const isCleanupBusy = cleanupBusy && cleanupDraft?.channel.id === channel.id;
              return (
                <div key={channel.id} className="flex flex-col gap-2 rounded-md border px-3 py-2.5 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={CHANNEL_STATE_VARIANT[channel.state]}>
                      {CHANNEL_STATE_LABEL[channel.state] ?? channel.state}
                    </Badge>
                    <span className="font-medium">{CHANNEL_KIND_LABEL[channel.kind] ?? channel.kind}</span>
                    <span className="min-w-0 break-all font-mono text-xs">{channel.name}</span>
                    {channel.cleanup_required && channel.state !== "cleaned" && (
                      <Badge variant="destructive" className="ml-auto">
                        待清理
                      </Badge>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground text-xs">
                    {channel.location && <span className="break-all">位置：{channel.location}</span>}
                    {channel.cleanup_note && <span className="break-all">说明：{channel.cleanup_note}</span>}
                    <span className="break-all">责任人：{channel.owner || "未登记"}</span>
                    {channel.cleanup_blocked_reason && (
                      <span className="break-all text-destructive">无法清理：{channel.cleanup_blocked_reason}</span>
                    )}
                    <span>
                      更新：
                      {Number.isNaN(new Date(channel.updated_at).getTime())
                        ? channel.updated_at
                        : new Date(channel.updated_at).toLocaleString("zh-CN")}
                    </span>
                  </div>
                  {channel.cleanup_required && channel.state !== "cleaned" && (
                    <div className="flex flex-col gap-2">
                      {cleanupDraft?.channel.id === channel.id ? (
                        <>
                          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                            <Input
                              value={cleanupDraft.note}
                              onChange={(event) =>
                                setCleanupDraft((draft) => (draft ? { ...draft, note: event.target.value } : draft))
                              }
                              placeholder="清理说明（可选）"
                              aria-label={`清理说明 ${channel.name}`}
                            />
                            <Input
                              value={cleanupDraft.owner}
                              onChange={(event) =>
                                setCleanupDraft((draft) => (draft ? { ...draft, owner: event.target.value } : draft))
                              }
                              placeholder="清理责任人（可选）"
                              aria-label={`清理责任人 ${channel.name}`}
                            />
                            <Input
                              value={cleanupDraft.blockedReason}
                              onChange={(event) =>
                                setCleanupDraft((draft) =>
                                  draft ? { ...draft, blockedReason: event.target.value } : draft,
                                )
                              }
                              placeholder="无法清理原因（可选）"
                              aria-label={`无法清理原因 ${channel.name}`}
                            />
                            <Input
                              value={cleanupDraft.reason}
                              onChange={(event) =>
                                setCleanupDraft((draft) => (draft ? { ...draft, reason: event.target.value } : draft))
                              }
                              placeholder="清理原因（必填）"
                              aria-label={`清理原因 ${channel.name}`}
                            />
                          </div>
                          <div className="flex gap-2">
                            <Button size="sm" onClick={() => void markCleaned()} disabled={isCleanupBusy}>
                              {isCleanupBusy ? "提交中…" : "确认已清理"}
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setCleanupDraft(null)}
                              disabled={isCleanupBusy}
                            >
                              取消
                            </Button>
                          </div>
                        </>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() =>
                            setCleanupDraft({
                              channel,
                              note: "",
                              owner: channel.owner ?? "",
                              blockedReason: channel.cleanup_blocked_reason ?? "",
                              reason: "",
                            })
                          }
                        >
                          <CheckIcon className="size-3.5" /> 标记已清理
                        </Button>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-3 text-xs">
          <span className="text-muted-foreground">
            {hasPages ? `第 ${offset + 1}–${offset + itemCount} 条，共 ${total} 条` : `共 ${total} 条`}
          </span>
          {hasPages && (
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={offset === 0 || loading}
                onClick={() => onPageChange(Math.max(0, offset - CHANNEL_PAGE_SIZE))}
              >
                上一页
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={offset + itemCount >= total || loading}
                onClick={() => onPageChange(offset + CHANNEL_PAGE_SIZE)}
              >
                下一页
              </Button>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 border-t pt-3 md:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <label htmlFor="channel-kind" className="text-muted-foreground text-xs">
              资源类型
            </label>
            <NativeSelect
              id="channel-kind"
              className="w-full"
              value={newKind}
              onChange={(event) => setNewKind(event.target.value as TaskChannelKind)}
            >
              {CHANNEL_KINDS.map((kind) => (
                <NativeSelectOption key={kind.value} value={kind.value}>
                  {kind.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="channel-name" className="text-muted-foreground text-xs">
              名称或目标侧标识
            </label>
            <Input
              id="channel-name"
              value={newName}
              onChange={(event) => setNewName(event.target.value)}
              placeholder="例如 qa-user / uploads/bridge.php"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="channel-location" className="text-muted-foreground text-xs">
              位置（可选）
            </label>
            <Input
              id="channel-location"
              value={newLocation}
              onChange={(event) => setNewLocation(event.target.value)}
              placeholder="目标系统 / 路径 / 主机"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="channel-note" className="text-muted-foreground text-xs">
              清理说明（可选）
            </label>
            <Input
              id="channel-note"
              value={newNote}
              onChange={(event) => setNewNote(event.target.value)}
              placeholder="删除测试账号、移除上传文件…"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="channel-owner" className="text-muted-foreground text-xs">
              清理责任人（可选）
            </label>
            <Input
              id="channel-owner"
              value={newOwner}
              onChange={(event) => setNewOwner(event.target.value)}
              placeholder="姓名 / 团队"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="channel-blocked-reason" className="text-muted-foreground text-xs">
              无法清理原因（可选）
            </label>
            <Input
              id="channel-blocked-reason"
              value={newBlockedReason}
              onChange={(event) => setNewBlockedReason(event.target.value)}
              placeholder="例如：账号由客户统一回收，需等待审批"
            />
          </div>
          <label
            htmlFor="channel-cleanup-required"
            className="flex cursor-pointer items-center gap-2 rounded-md border px-3 py-2 text-sm"
          >
            <Checkbox
              id="channel-cleanup-required"
              checked={newCleanupRequired}
              onCheckedChange={(checked) => setNewCleanupRequired(Boolean(checked))}
            />
            需要后续清理
          </label>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="channel-reason" className="text-muted-foreground text-xs">
              登记原因（必填，进入审计）
            </label>
            <Input
              id="channel-reason"
              value={newReason}
              onChange={(event) => setNewReason(event.target.value)}
              placeholder="例如：授权测试创建的临时账号"
            />
          </div>
          <div className="flex justify-end md:col-span-2">
            <Button size="sm" onClick={() => void addChannel()} disabled={adding}>
              <PlusIcon className="size-3.5" /> {adding ? "登记中…" : "登记清理资源"}
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
