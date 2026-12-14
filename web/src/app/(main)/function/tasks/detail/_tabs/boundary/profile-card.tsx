"use client";

import * as React from "react";

import { ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ProgramAction, ProgramEnforcement, ProgramProfile, TaskPolicyChange } from "@/lib/types";

import { ACTIONS, joinValues, SCOPE_MODES, type ScopeMode } from "./constants";

const ENFORCEMENT_CHANNEL_LABEL: Record<string, string> = {
  native_http: "原生 HTTP 请求",
  pivot: "跳板转发",
  auth: "认证与凭据",
  script: "脚本执行",
  external_process: "外部进程",
  mcp: "MCP 服务",
  custom_tool: "自定义工具",
  listener: "监听器",
};

const ENFORCEMENT_STATUS_LABEL: Record<string, string> = {
  enforced: "已强制",
  partial: "部分强制",
  unavailable: "无法强制",
};

const ENFORCEMENT_STATUS_VARIANT: Record<string, "secondary" | "outline" | "destructive"> = {
  enforced: "secondary",
  partial: "outline",
  unavailable: "destructive",
};

export interface ProfileSaveResult {
  program_profile?: ProgramProfile;
  enforcement?: Record<string, ProgramEnforcement>;
  read_only: boolean;
  read_only_reason?: string;
  last_change?: TaskPolicyChange | null;
}

interface BoundaryProfileCardProps {
  taskId: string;
  profile: ProgramProfile;
  enforcement: Record<string, ProgramEnforcement>;
  readOnly: boolean;
  readOnlyReason: string;
  onSaved: (result: ProfileSaveResult) => void;
  onChangesUpdated: (changes: TaskPolicyChange[]) => void;
}

export function BoundaryProfileCard({
  taskId,
  profile,
  enforcement,
  readOnly,
  readOnlyReason,
  onSaved,
  onChangesUpdated,
}: BoundaryProfileCardProps) {
  const [saving, setSaving] = React.useState(false);
  const [reason, setReason] = React.useState("");
  const [scope, setScope] = React.useState(() => joinValues(profile.scope));
  const [excluded, setExcluded] = React.useState(() => joinValues(profile.excluded));
  const [sensitiveTargets, setSensitiveTargets] = React.useState(() => joinValues(profile.sensitive_targets));
  const [services, setServices] = React.useState(() => (profile.services ?? []).join(", "));
  const [platform, setPlatform] = React.useState(profile.platform ?? "");
  const [handle, setHandle] = React.useState(profile.handle ?? "");
  const [emergencyContact, setEmergencyContact] = React.useState(profile.emergency_contact ?? "");
  const [rps, setRps] = React.useState(profile.rps ? String(profile.rps) : "");
  const [maxConcurrency, setMaxConcurrency] = React.useState(
    profile.max_concurrency ? String(profile.max_concurrency) : "",
  );
  const [windowStart, setWindowStart] = React.useState(profile.window_start ?? "");
  const [windowEnd, setWindowEnd] = React.useState(profile.window_end ?? "");
  const [scopeMode, setScopeMode] = React.useState<ScopeMode>(profile.scope_mode ?? "inherit");
  const [dryRun, setDryRun] = React.useState(profile.dry_run ?? false);
  const [allowedActions, setAllowedActions] = React.useState<Set<ProgramAction>>(
    () => new Set(profile.allowed_actions ?? []),
  );
  const [approvalActions, setApprovalActions] = React.useState<Set<ProgramAction>>(
    () => new Set(profile.approval_required ?? []),
  );

  React.useEffect(() => {
    setScope(joinValues(profile.scope));
    setExcluded(joinValues(profile.excluded));
    setSensitiveTargets(joinValues(profile.sensitive_targets));
    setServices((profile.services ?? []).join(", "));
    setPlatform(profile.platform ?? "");
    setHandle(profile.handle ?? "");
    setEmergencyContact(profile.emergency_contact ?? "");
    setRps(profile.rps ? String(profile.rps) : "");
    setMaxConcurrency(profile.max_concurrency ? String(profile.max_concurrency) : "");
    setWindowStart(profile.window_start ?? "");
    setWindowEnd(profile.window_end ?? "");
    setScopeMode(profile.scope_mode ?? "inherit");
    setDryRun(profile.dry_run ?? false);
    setAllowedActions(new Set(profile.allowed_actions ?? []));
    setApprovalActions(new Set(profile.approval_required ?? []));
  }, [profile]);

  const toggleAllowed = (action: ProgramAction, checked: boolean) => {
    setAllowedActions((current) => {
      const next = new Set(current);
      if (checked) next.add(action);
      else next.delete(action);
      if (!checked) {
        setApprovalActions((approvals) => {
          if (!approvals.has(action)) return approvals;
          const nextApprovals = new Set(approvals);
          nextApprovals.delete(action);
          return nextApprovals;
        });
      }
      return next;
    });
  };

  const toggleApproval = (action: ProgramAction, checked: boolean) => {
    if (checked && allowedActions.size > 0 && !allowedActions.has(action)) return;
    setApprovalActions((current) => {
      const next = new Set(current);
      if (checked) next.add(action);
      else next.delete(action);
      return next;
    });
  };

  const save = async () => {
    if (!reason.trim()) {
      toast.error("请填写变更原因");
      return;
    }
    setSaving(true);
    try {
      const next: ProgramProfile = {
        ...profile,
        platform: platform.trim(),
        handle: handle.trim(),
        scope: scope
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean),
        excluded: excluded
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean),
        sensitive_targets: sensitiveTargets
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean),
        services: services
          .split(/[\s,，]+/)
          .map((item) => item.trim())
          .filter(Boolean),
        allowed_actions: [...allowedActions],
        approval_required:
          allowedActions.size === 0
            ? [...approvalActions]
            : [...approvalActions].filter((action) => allowedActions.has(action)),
        emergency_contact: emergencyContact.trim(),
        rps: Number.parseInt(rps, 10) || 0,
        max_concurrency: Number.parseInt(maxConcurrency, 10) || 0,
        window_start: windowStart.trim(),
        window_end: windowEnd.trim(),
        scope_mode: scopeMode,
        dry_run: dryRun,
      };
      const result = await api.setTaskProgramProfile(taskId, next, reason.trim());
      onSaved(result);
      setReason("");
      toast.success("执行策略已保存");
      try {
        onChangesUpdated(await api.taskPolicyChanges(taskId, 50));
      } catch (error) {
        toast.warning(`执行策略已保存，审计刷新失败：${error instanceof Error ? error.message : String(error)}`);
      }
    } catch (error) {
      toast.error(`保存执行策略失败：${error instanceof Error ? error.message : String(error)}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-emerald-500" /> 任务执行策略
          <Badge variant={readOnly ? "destructive" : "secondary"}>{readOnly ? "只读" : "可执行"}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {readOnly && (
          <p className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-destructive text-xs">
            当前任务处于只读模式：{readOnlyReason || "没有可执行的授权边界"}。补齐公司、预授权 CIDR
            或执行策略后可恢复执行。
          </p>
        )}

        {Object.keys(enforcement).length > 0 && (
          <div className="flex flex-col gap-2">
            <span className="text-muted-foreground text-xs">各通道强制状态</span>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {Object.entries(enforcement).map(([channel, state]) => (
                <div key={channel} className="flex flex-col gap-1 rounded-md border px-3 py-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-sm">{ENFORCEMENT_CHANNEL_LABEL[channel] ?? channel}</span>
                    <Badge variant={ENFORCEMENT_STATUS_VARIANT[state.status] ?? "outline"}>
                      {ENFORCEMENT_STATUS_LABEL[state.status] ?? state.status}
                    </Badge>
                  </div>
                  {state.note && <p className="text-muted-foreground">{state.note}</p>}
                  {state.status === "unavailable" && <p className="text-destructive">该通道不受系统强制约束</p>}
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-scope" className="text-muted-foreground text-xs">
              授权范围（每行一个域名、URL 前缀或 IP/CIDR）
            </label>
            <Textarea
              id="program-scope"
              value={scope}
              onChange={(event) => setScope(event.target.value)}
              placeholder={"app.example.com\nhttps://api.example.com/v1\n10.20.0.0/16"}
              className="min-h-24 font-mono md:text-sm"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-excluded" className="text-muted-foreground text-xs">
              排除目标（每行一个，优先级高于授权范围）
            </label>
            <Textarea
              id="program-excluded"
              value={excluded}
              onChange={(event) => setExcluded(event.target.value)}
              placeholder={"admin.example.com\n10.20.1.0/24"}
              className="min-h-24 font-mono md:text-sm"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-sensitive" className="text-muted-foreground text-xs">
              敏感目标（每行一个域名、URL 前缀或 IP/CIDR；命中需要明确审批）
            </label>
            <Textarea
              id="program-sensitive"
              value={sensitiveTargets}
              onChange={(event) => setSensitiveTargets(event.target.value)}
              placeholder={"admin.example.com\nhttps://billing.example.com\n10.20.2.0/24"}
              className="min-h-24 font-mono md:text-sm"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-scope-mode" className="text-muted-foreground text-xs">
              范围模式
            </label>
            <NativeSelect
              id="program-scope-mode"
              className="w-full"
              value={scopeMode}
              onChange={(event) => {
                const next = SCOPE_MODES.find((mode) => mode.value === event.target.value);
                if (next) setScopeMode(next.value);
              }}
            >
              {SCOPE_MODES.map((mode) => (
                <NativeSelectOption key={mode.value} value={mode.value}>
                  {mode.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <label
            htmlFor="program-dry-run"
            className="flex cursor-pointer items-center gap-2 self-start rounded-md border px-3 py-2 text-sm"
          >
            <Checkbox
              id="program-dry-run"
              checked={dryRun}
              onCheckedChange={(checked) => setDryRun(Boolean(checked))}
            />
            只读演练
          </label>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-services" className="text-muted-foreground text-xs">
              允许服务（名称或端口，逗号分隔；留空不限制）
            </label>
            <Input
              id="program-services"
              value={services}
              onChange={(event) => setServices(event.target.value)}
              placeholder="http, https, ssh, 3306"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-contact" className="text-muted-foreground text-xs">
              紧急联系人
            </label>
            <Input
              id="program-contact"
              value={emergencyContact}
              onChange={(event) => setEmergencyContact(event.target.value)}
              placeholder="姓名 / 电话 / 工单地址"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="program-rps" className="text-muted-foreground text-xs">
                每秒请求上限
              </label>
              <Input
                id="program-rps"
                type="number"
                min={0}
                max={100}
                value={rps}
                onChange={(event) => setRps(event.target.value)}
                placeholder="1"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="program-concurrency" className="text-muted-foreground text-xs">
                并发上限
              </label>
              <Input
                id="program-concurrency"
                type="number"
                min={0}
                max={32}
                value={maxConcurrency}
                onChange={(event) => setMaxConcurrency(event.target.value)}
                placeholder="2"
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="program-window-start" className="text-muted-foreground text-xs">
                时间窗开始
              </label>
              <Input
                id="program-window-start"
                type="time"
                value={windowStart}
                onChange={(event) => setWindowStart(event.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="program-window-end" className="text-muted-foreground text-xs">
                时间窗结束
              </label>
              <Input
                id="program-window-end"
                type="time"
                value={windowEnd}
                onChange={(event) => setWindowEnd(event.target.value)}
              />
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-platform" className="text-muted-foreground text-xs">
              平台标识（可选）
            </label>
            <Input
              id="program-platform"
              value={platform}
              onChange={(event) => setPlatform(event.target.value)}
              placeholder="例如：内部 SRC / 客户项目"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="program-handle" className="text-muted-foreground text-xs">
              项目编号（可选）
            </label>
            <Input
              id="program-handle"
              value={handle}
              onChange={(event) => setHandle(event.target.value)}
              placeholder="例如：PROJ-2026-014"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <div className="flex flex-col gap-2">
            <span className="text-muted-foreground text-xs">
              允许的动作类别（留空表示全部允许；审批项必须是已允许项）
            </span>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {ACTIONS.map((action) => (
                <label
                  key={action.value}
                  htmlFor={`allowed-${action.value}`}
                  className="flex cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm"
                >
                  <Checkbox
                    id={`allowed-${action.value}`}
                    checked={allowedActions.has(action.value)}
                    onCheckedChange={(checked) => toggleAllowed(action.value, Boolean(checked))}
                  />
                  {action.label}
                </label>
              ))}
            </div>
          </div>
          <div className="flex flex-col gap-2">
            <span className="text-muted-foreground text-xs">需要人工审批的动作类别</span>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {ACTIONS.map((action) => {
                const allowed = allowedActions.size === 0 || allowedActions.has(action.value);
                return (
                  <label
                    key={action.value}
                    htmlFor={`approval-${action.value}`}
                    className={`flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm ${
                      allowed ? "cursor-pointer" : "cursor-not-allowed opacity-50"
                    }`}
                  >
                    <Checkbox
                      id={`approval-${action.value}`}
                      checked={approvalActions.has(action.value)}
                      disabled={!allowed}
                      onCheckedChange={(checked) => toggleApproval(action.value, Boolean(checked))}
                    />
                    {action.label}
                  </label>
                );
              })}
            </div>
          </div>
        </div>

        <div className="flex flex-col gap-1.5">
          <label htmlFor="program-reason" className="text-muted-foreground text-xs">
            变更原因（保存时必填，进入审计）
          </label>
          <Input
            id="program-reason"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder="例如：客户确认新增订单接口与 10.20.0.0/16"
          />
        </div>
        <div className="flex justify-end">
          <Button size="sm" onClick={() => void save()} disabled={saving}>
            {saving ? "保存中…" : "保存执行策略"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
