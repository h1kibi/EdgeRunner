"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronUpIcon, HistoryIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CHANNEL_KIND_LABEL, CHANNEL_STATE_LABEL } from "@/lib/task-channel";
import type { TaskChannelKind, TaskChannelState, TaskPolicyChange } from "@/lib/types";

import { ACTIONS, SCOPE_MODE_LABEL, type ScopeMode } from "./constants";

const CHANGE_KIND_LABEL: Record<string, string> = {
  program_profile: "执行策略",
  authorized_cidrs: "预授权范围",
  emergency_stop: "紧急停止",
  emergency_stop_cleared: "解除紧急停止",
  channel_inventory: "清理台账登记",
  channel_cleanup: "清理确认",
};

const CHANGE_FIELD_LABEL: Record<string, string> = {
  platform: "平台标识",
  handle: "项目编号",
  scope: "范围",
  excluded: "排除",
  sensitive_targets: "敏感目标",
  services: "服务",
  allowed_actions: "允许动作",
  approval_required: "审批动作",
  rps: "每秒请求上限",
  max_concurrency: "并发上限",
  window_start: "时间窗开始",
  window_end: "时间窗结束",
  scope_mode: "范围模式",
  dry_run: "演练模式",
  emergency_contact: "紧急联系人",
  x_bug_bounty: "众测范围标识",
};

const ACTION_LABEL: Record<string, string> = Object.fromEntries(ACTIONS.map((action) => [action.value, action.label]));

const CHANNEL_LINE =
  /^([a-z_]+)\/(.*) state=([a-z_]+) cleanup_required=(true|false) owner_set=(true|false) blocked=(true|false)$/;

// channelAuditLine 记录的是 kind/name state=... cleanup_required=... 的一行摘要。
// 审计界面把它拆成中文状态，不把内部字段名和布尔值原样展示给操作者。
function formatChannelLine(item: string): string {
  const match = item.match(CHANNEL_LINE);
  if (!match) return item;
  const [, kind, name, state, cleanupRequired, ownerSet, blocked] = match;
  const kindLabel = kind in CHANNEL_KIND_LABEL ? CHANNEL_KIND_LABEL[kind as TaskChannelKind] : kind;
  const stateLabel = state in CHANNEL_STATE_LABEL ? CHANNEL_STATE_LABEL[state as TaskChannelState] : state;
  return [
    `${kindLabel} ${name}`,
    stateLabel,
    cleanupRequired === "true" ? "需要清理" : "无需清理",
    ownerSet === "true" ? "已登记责任人" : "未登记责任人",
    blocked === "true" ? "已登记无法清理原因" : "未登记无法清理原因",
  ].join(" · ");
}

function formatChangeItem(item: string) {
  const channelLine = formatChannelLine(item);
  if (channelLine !== item) return channelLine;
  try {
    const parsed = JSON.parse(item) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return Object.entries(parsed as Record<string, unknown>)
        .map(([key, value]) => {
          const label = CHANGE_FIELD_LABEL[key] ?? key;
          let text = "—";
          if (Array.isArray(value)) text = value.join("、");
          else if (value != null && value !== "") text = String(value);
          return `${label}：${text}`;
        })
        .join("；");
    }
  } catch {
    // Not JSON; show the recorded text as-is.
  }
  return item;
}

function parseProfile(item: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(item);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return Object.fromEntries(Object.entries(parsed));
    }
  } catch {
    // Not JSON; the caller falls back to the generic before/after text.
  }
  return null;
}

function formatProfileValue(field: string, value: unknown): string {
  if (value == null || value === "") return "—";
  if (Array.isArray(value)) {
    const parts = value
      .filter((item): item is string => typeof item === "string")
      .map((item) =>
        field === "allowed_actions" || field === "approval_required" ? (ACTION_LABEL[item] ?? item) : item,
      );
    return parts.length > 0 ? parts.join("、") : "—";
  }
  if (typeof value === "boolean") return value ? "是" : "否";
  if (field === "scope_mode" && typeof value === "string") {
    return value in SCOPE_MODE_LABEL ? SCOPE_MODE_LABEL[value as ScopeMode] : value;
  }
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

interface ProfileFieldChange {
  field: string;
  label: string;
  before: string;
  after: string;
}

function profileFieldChanges(beforeItems: string[], afterItems: string[]): ProfileFieldChange[] {
  const before = beforeItems.map(parseProfile).find((item): item is Record<string, unknown> => item !== null) ?? {};
  const after = afterItems.map(parseProfile).find((item): item is Record<string, unknown> => item !== null) ?? {};
  const fields = new Set([...Object.keys(before), ...Object.keys(after)]);
  return [...fields]
    .filter((field) => JSON.stringify(before[field] ?? null) !== JSON.stringify(after[field] ?? null))
    .map((field) => ({
      field,
      label: CHANGE_FIELD_LABEL[field] ?? field,
      before: formatProfileValue(field, before[field]),
      after: formatProfileValue(field, after[field]),
    }));
}

function ProfileDiffTable({ changes }: { changes: ProfileFieldChange[] }) {
  return (
    <div className="overflow-x-auto rounded-md border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="w-40">字段</TableHead>
            <TableHead>变更前</TableHead>
            <TableHead>变更后</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {changes.map((change) => (
            <TableRow key={change.field}>
              <TableCell className="whitespace-normal align-top font-medium">{change.label}</TableCell>
              <TableCell className="whitespace-normal break-words align-top">{change.before}</TableCell>
              <TableCell className="whitespace-normal break-words align-top">{change.after}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function ChangeItems({ label, items }: { label: string; items: string[] }) {
  return (
    <div className="flex flex-col gap-1">
      <span>{label}</span>
      <ul className="list-disc space-y-0.5 break-words pl-5">
        {items.length === 0 ? <li>—</li> : items.map((item) => <li key={item}>{formatChangeItem(item)}</li>)}
      </ul>
    </div>
  );
}

function AuditEntry({ change }: { change: TaskPolicyChange }) {
  const [expanded, setExpanded] = React.useState(false);
  const profileChanges = change.kind === "program_profile" ? profileFieldChanges(change.before, change.after) : [];
  const hasProfileDiff = profileChanges.length > 0;
  const hasGenericChanges = !hasProfileDiff && (change.before.length > 0 || change.after.length > 0);
  const truncated = hasProfileDiff ? profileChanges.length > 3 : change.before.length > 3 || change.after.length > 3;

  const preview = (items: string[]) =>
    items.length === 0
      ? "—"
      : `${items.slice(0, 3).map(formatChangeItem).join("；")}${items.length > 3 ? `…（共 ${items.length} 项）` : ""}`;

  const profilePreview = hasProfileDiff
    ? `${profileChanges
        .slice(0, 3)
        .map((item) => `${item.label}：${item.before} → ${item.after}`)
        .join("；")}${profileChanges.length > 3 ? `…（共 ${profileChanges.length} 项）` : ""}`
    : "";

  return (
    <div className="flex flex-col gap-1 rounded-md border px-3 py-2.5 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{CHANGE_KIND_LABEL[change.kind] ?? change.kind}</Badge>
        <span className="font-medium">{change.operator || "console"}</span>
        <span className="text-muted-foreground text-xs">
          {Number.isNaN(new Date(change.created_at).getTime())
            ? change.created_at
            : new Date(change.created_at).toLocaleString("zh-CN")}
        </span>
      </div>
      <p className="break-words">{change.reason}</p>
      {(hasProfileDiff || hasGenericChanges) && (
        <>
          {expanded && hasProfileDiff && <ProfileDiffTable changes={profileChanges} />}
          {expanded && !hasProfileDiff && (
            <div className="flex flex-col gap-2 text-muted-foreground text-xs">
              <ChangeItems label="变更前：" items={change.before} />
              <ChangeItems label="变更后：" items={change.after} />
            </div>
          )}
          {!expanded && (
            <p className="break-words text-muted-foreground text-xs">
              {hasProfileDiff ? profilePreview : `变更前：${preview(change.before)} · 变更后：${preview(change.after)}`}
            </p>
          )}
          {truncated && (
            <Button
              size="sm"
              variant="ghost"
              className="self-start"
              aria-expanded={expanded}
              onClick={() => setExpanded((current) => !current)}
            >
              {expanded ? <ChevronUpIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
              {expanded ? "收起" : "查看全部"}
            </Button>
          )}
        </>
      )}
    </div>
  );
}

export function BoundaryAuditCard({ changes }: { changes: TaskPolicyChange[] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <HistoryIcon className="size-4 text-amber-500" /> 策略与清理审计
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {changes.length === 0 ? (
          <p className="text-muted-foreground text-sm">暂无审计记录。</p>
        ) : (
          changes.map((change) => <AuditEntry key={change.id} change={change} />)
        )}
      </CardContent>
    </Card>
  );
}
