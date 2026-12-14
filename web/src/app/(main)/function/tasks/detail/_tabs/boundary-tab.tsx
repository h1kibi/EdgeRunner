"use client";

import * as React from "react";

import { AlertTriangleIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { ProgramEnforcement, ProgramProfile, TaskChannelsResponse, TaskPolicyChange } from "@/lib/types";

import { BoundaryAuditCard } from "./boundary/audit-card";
import { BoundaryCleanupCard } from "./boundary/cleanup-card";
import { CHANNEL_PAGE_SIZE } from "./boundary/constants";
import { BoundaryProfileCard, type ProfileSaveResult } from "./boundary/profile-card";

export function BoundaryTab({ taskId }: { taskId: string }) {
  const [profile, setProfile] = React.useState<ProgramProfile | null>(null);
  const [enforcement, setEnforcement] = React.useState<Record<string, ProgramEnforcement>>({});
  const [readOnly, setReadOnly] = React.useState(false);
  const [readOnlyReason, setReadOnlyReason] = React.useState("");
  const [channels, setChannels] = React.useState<TaskChannelsResponse | null>(null);
  const [channelOffset, setChannelOffset] = React.useState(0);
  const channelOffsetRef = React.useRef(0);
  const [changes, setChanges] = React.useState<TaskPolicyChange[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");

  const reload = React.useCallback(
    async (offset = channelOffsetRef.current) => {
      setLoading(true);
      setLoadError("");
      try {
        const [profileResult, channelResult, changeResult] = await Promise.all([
          api.taskProgramProfile(taskId),
          api.taskChannels(taskId, CHANNEL_PAGE_SIZE, offset),
          api.taskPolicyChanges(taskId, 50),
        ]);
        setProfile(profileResult.program_profile ?? {});
        setEnforcement(profileResult.enforcement ?? {});
        setReadOnly(profileResult.read_only);
        setReadOnlyReason(profileResult.read_only_reason ?? "");
        setChannels(channelResult);
        setChannelOffset(offset);
        channelOffsetRef.current = offset;
        setChanges(changeResult);
      } catch (error) {
        setLoadError(error instanceof Error ? error.message : String(error));
      } finally {
        setLoading(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void reload(0);
  }, [reload]);

  const refreshLedger = React.useCallback(
    async (offset: number) => {
      const [channelResult, changeResult] = await Promise.all([
        api.taskChannels(taskId, CHANNEL_PAGE_SIZE, offset),
        api.taskPolicyChanges(taskId, 50),
      ]);
      setChannels(channelResult);
      setChannelOffset(offset);
      channelOffsetRef.current = offset;
      setChanges(changeResult);
    },
    [taskId],
  );

  const changeChannelPage = React.useCallback(
    async (offset: number) => {
      setLoading(true);
      try {
        await refreshLedger(offset);
        setLoadError("");
      } catch (error) {
        toast.error(`台账翻页失败：${error instanceof Error ? error.message : String(error)}`);
      } finally {
        setLoading(false);
      }
    },
    [refreshLedger],
  );

  const applySavedProfile = React.useCallback((result: ProfileSaveResult) => {
    setProfile(result.program_profile ?? {});
    if (result.enforcement) setEnforcement(result.enforcement);
    setReadOnly(result.read_only);
    setReadOnlyReason(result.read_only_reason ?? "");
  }, []);

  if (!profile && loadError) {
    return (
      <Card className="border-destructive/40">
        <CardContent className="flex flex-wrap items-center gap-3 py-6 text-destructive text-sm">
          <AlertTriangleIcon className="size-4 shrink-0" />
          <span className="min-w-0 break-words">读取授权与清理台账失败：{loadError}</span>
          <Button size="sm" variant="outline" className="ml-auto" onClick={() => void reload()}>
            重试
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (!profile) {
    return (
      <Card>
        <CardContent className="py-8 text-muted-foreground text-sm">正在读取授权与清理台账…</CardContent>
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {loadError && (
        <Card className="border-destructive/40">
          <CardContent className="flex items-start gap-2 py-4 text-destructive text-sm">
            <AlertTriangleIcon className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0 break-words">读取失败：{loadError}</span>
            <Button size="sm" variant="outline" className="ml-auto shrink-0" onClick={() => void reload()}>
              重试
            </Button>
          </CardContent>
        </Card>
      )}

      <BoundaryProfileCard
        taskId={taskId}
        profile={profile ?? {}}
        enforcement={enforcement}
        readOnly={readOnly}
        readOnlyReason={readOnlyReason}
        onSaved={applySavedProfile}
        onChangesUpdated={setChanges}
      />
      <BoundaryCleanupCard
        taskId={taskId}
        channels={channels}
        offset={channelOffset}
        loading={loading}
        onPageChange={changeChannelPage}
        onLedgerRefresh={refreshLedger}
      />
      <BoundaryAuditCard changes={changes} />
    </div>
  );
}
