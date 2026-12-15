"use client";

import * as React from "react";

import { BugIcon, LayersIcon, MergeIcon, RefreshCwIcon, UnlinkIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { Finding, FindingCase, FindingCaseGroup, FindingsPage, Severity } from "@/lib/types";
import { cn } from "@/lib/utils";

import { FindingsTable, SEVERITIES } from "./findings-table";

type RowProps = Omit<React.ComponentProps<typeof FindingsTable>, "items" | "selectAllLabel">;

interface CaseGroupsProps extends RowProps {
  groups: FindingCaseGroup[];
  groupPage: number;
  groupPageSize: number;
  groupTotal: number;
  memberRefresh: number;
  onGroupPageChange: (page: number) => void;
  onGroupPageSizeChange: (pageSize: number) => void;
  loadMembers: (caseKey: string, page: number, pageSize: number) => Promise<FindingsPage>;
  onMembershipChanged: () => void;
}

const MEMBER_PAGE_SIZES = [10, 20, 50];

function reportStatusLabel(status?: string) {
  if (status === "completed") return "已完成";
  if (status === "in_review") return "复核中";
  return "草稿";
}

interface MemberState {
  items: Finding[];
  total: number;
  page: number;
  pageSize: number;
  loading: boolean;
  error: string;
}

// The case view returns only the first page of each group. It can replace the
// members in place only when that preview actually covers the displayed page.
function snapshotCoversPage(group: FindingCaseGroup, page: number, pageSize: number): boolean {
  return (
    page === 1 && (pageSize === group.items.length || (group.count <= pageSize && group.items.length === group.count))
  );
}

function CaseGroupCard({
  group,
  memberRefresh,
  rowProps,
  loadMembers,
  onMembershipChanged,
}: {
  group: FindingCaseGroup;
  memberRefresh: number;
  rowProps: RowProps;
  loadMembers: CaseGroupsProps["loadMembers"];
  onMembershipChanged: CaseGroupsProps["onMembershipChanged"];
}) {
  const caseKey = group.case_id ?? "ungrouped";
  const [state, setState] = React.useState<MemberState>({
    items: group.items,
    total: group.count,
    page: 1,
    pageSize: MEMBER_PAGE_SIZES.includes(group.items.length) ? group.items.length : 20,
    loading: false,
    error: "",
  });

  // Membership changes update the exact total. First-page snapshots refresh
  // members only when the snapshot covers the page size exactly; replacing a
  // 50-row page with the server's 20-row preview would make the table and the
  // pagination disagree.
  React.useEffect(() => {
    setState((current) => {
      if (snapshotCoversPage(group, current.page, current.pageSize)) {
        if (current.total === group.count && current.items === group.items) return current;
        return { ...current, items: group.items, total: group.count };
      }
      if (current.total === group.count) return current;
      return { ...current, total: group.count };
    });
  }, [group]);

  const requestSeq = React.useRef(0);

  const load = React.useCallback(
    async (page: number, pageSize: number) => {
      const seq = ++requestSeq.current;
      setState((current) => ({ ...current, page, pageSize, loading: true, error: "" }));
      try {
        const result = await loadMembers(caseKey, page, pageSize);
        if (seq !== requestSeq.current) return;
        setState({
          items: result.items,
          total: result.total,
          page: result.page,
          pageSize: result.page_size,
          loading: false,
          error: "",
        });
      } catch (error) {
        if (seq !== requestSeq.current) return;
        setState((current) => ({ ...current, loading: false, error: (error as Error).message }));
      }
    },
    [caseKey, loadMembers],
  );

  // The first-page preview cannot update a larger page or page 2+. Reload the
  // visible page when the group total or severity mix changes, and clamp the
  // page when a deletion makes it out of range.
  const lastSnapshotRef = React.useRef({
    count: group.count,
    critical: group.critical,
    high: group.high,
    medium: group.medium,
    low: group.low,
  });
  React.useEffect(() => {
    const previous = lastSnapshotRef.current;
    lastSnapshotRef.current = {
      count: group.count,
      critical: group.critical,
      high: group.high,
      medium: group.medium,
      low: group.low,
    };
    if (
      previous.count === group.count &&
      previous.critical === group.critical &&
      previous.high === group.high &&
      previous.medium === group.medium &&
      previous.low === group.low
    ) {
      return;
    }
    if (snapshotCoversPage(group, state.page, state.pageSize)) return;
    const lastPage = Math.max(1, Math.ceil(group.count / state.pageSize));
    void load(Math.min(state.page, lastPage), state.pageSize);
  }, [group, load, state.page, state.pageSize]);

  // Inline mutations and retests can change rows without changing group totals.
  const memberRefreshRef = React.useRef(memberRefresh);
  React.useEffect(() => {
    if (memberRefreshRef.current === memberRefresh) return;
    memberRefreshRef.current = memberRefresh;
    const lastPage = Math.max(1, Math.ceil(group.count / state.pageSize));
    void load(Math.min(state.page, lastPage), state.pageSize);
  }, [group.count, load, memberRefresh, state.page, state.pageSize]);

  const [membershipBusy, setMembershipBusy] = React.useState(false);
  const [mergeOpen, setMergeOpen] = React.useState(false);
  const [targetCases, setTargetCases] = React.useState<FindingCase[]>([]);
  const [targetCaseID, setTargetCaseID] = React.useState("");
  const [casesLoading, setCasesLoading] = React.useState(false);

  const selectedMembers = state.items.filter(
    (finding) => finding.finding_id && rowProps.selectedIds.has(finding.finding_id),
  );
  const selectedFindingIDs = selectedMembers
    .map((finding) => finding.finding_id)
    .filter((id): id is string => Boolean(id));
  const selectedTaskIDs = new Set(
    selectedMembers.map((finding) => finding.task_id).filter((id): id is string => Boolean(id)),
  );
  const selectedTaskID = selectedTaskIDs.size === 1 ? [...selectedTaskIDs][0] : undefined;

  const updateMembers = async (action: (findingID: string) => Promise<unknown>, successMessage: string) => {
    const succeeded: string[] = [];
    let failed = 0;
    let firstError = "";
    setMembershipBusy(true);
    for (const findingID of selectedFindingIDs) {
      try {
        await action(findingID);
        succeeded.push(findingID);
      } catch (error) {
        failed += 1;
        if (!firstError) firstError = error instanceof Error ? error.message : String(error);
      }
    }
    setMembershipBusy(false);
    if (succeeded.length > 0) rowProps.onToggleSelectedPage(succeeded, false);
    if (failed > 0) {
      toast.error(`${failed} 条发现未能更新根因：${firstError}`);
    } else {
      toast.success(successMessage);
    }
    onMembershipChanged();
  };

  const removeSelected = () => {
    const caseID = group.case_id;
    if (!caseID || selectedFindingIDs.length === 0) return;
    const count = selectedFindingIDs.length;
    void updateMembers((findingID) => api.removeFindingCaseMember(caseID, findingID), `已将 ${count} 条发现移出本根因`);
  };

  const openMerge = async () => {
    if (!selectedTaskID || selectedFindingIDs.length === 0) return;
    setMergeOpen(true);
    setTargetCaseID("");
    setTargetCases([]);
    setCasesLoading(true);
    try {
      const cases = await api.findingCases(selectedTaskID);
      setTargetCases(cases.filter((item) => String(item.id) !== group.case_id));
    } catch (error) {
      toast.error(`读取根因列表失败：${error instanceof Error ? error.message : String(error)}`);
    } finally {
      setCasesLoading(false);
    }
  };

  const mergeSelected = () => {
    if (!targetCaseID || selectedFindingIDs.length === 0) return;
    const caseID = targetCaseID;
    const count = selectedFindingIDs.length;
    setMergeOpen(false);
    void updateMembers(
      (findingID) => api.addFindingCaseMember(caseID, findingID),
      `已将 ${count} 条发现并入根因 #${caseID}`,
    );
  };

  const ungrouped = !group.case_id;
  const title = ungrouped ? "未归组发现" : group.vulnclass || "未分类";
  let targetPlaceholder = "选择目标根因";
  if (casesLoading) targetPlaceholder = "正在读取根因列表…";
  else if (targetCases.length === 0) targetPlaceholder = "没有可并入的根因";
  const severityCounts: Record<Severity, number> = {
    critical: group.critical,
    high: group.high,
    medium: group.medium,
    low: group.low,
  };

  return (
    <Card className="gap-0 py-0">
      <CardHeader className="px-4 py-3">
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          <div className="flex min-w-0 flex-1 items-center gap-3">
            <LayersIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
            <CardTitle className="flex min-w-0 items-center gap-2 text-sm">
              <span className="truncate">{title}</span>
              {group.case_id ? (
                <Badge variant="secondary" className="shrink-0">
                  根因 #{group.case_id}
                </Badge>
              ) : null}
              {group.case_id && group.report_version ? (
                <Badge variant="outline" className="shrink-0">
                  统一报告 v{group.report_version} · {reportStatusLabel(group.report_status)}
                </Badge>
              ) : null}
            </CardTitle>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline">
              <BugIcon aria-hidden="true" />
              {group.count}
            </Badge>
            {SEVERITIES.map((level) => {
              const count = severityCounts[level] ?? 0;
              if (count === 0) return null;
              return (
                <span key={level} className="inline-flex items-center gap-1">
                  <StatusBadge domain="severity" value={level} dot />
                  <span className="text-muted-foreground text-xs tabular-nums">{count}</span>
                </span>
              );
            })}
          </div>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground text-xs">已选 {selectedFindingIDs.length} 条</span>
          {group.case_id && (
            <Button
              size="sm"
              variant="outline"
              disabled={membershipBusy || selectedFindingIDs.length === 0}
              onClick={() => removeSelected()}
            >
              <UnlinkIcon /> 移出本根因
            </Button>
          )}
          <Button
            size="sm"
            variant="outline"
            disabled={membershipBusy || selectedFindingIDs.length === 0 || !selectedTaskID}
            title={selectedFindingIDs.length > 0 && !selectedTaskID ? "请选择同一任务下的发现" : undefined}
            onClick={() => void openMerge()}
          >
            <MergeIcon /> 并入其他根因
          </Button>
        </div>
      </CardHeader>
      <CardContent className={cn("px-0", state.loading && "opacity-70")} aria-busy={state.loading}>
        {state.error ? (
          <div role="alert" className="flex flex-wrap items-center gap-3 px-4 py-3 text-destructive text-sm">
            <span className="min-w-0 break-words">成员加载失败：{state.error}</span>
            <Button size="sm" variant="outline" onClick={() => void load(state.page, state.pageSize)}>
              <RefreshCwIcon /> 重试
            </Button>
          </div>
        ) : (
          <>
            <FindingsTable items={state.items} selectAllLabel="选择本根因当前页全部" {...rowProps} />
            <TablePagination
              page={state.page}
              pageSize={state.pageSize}
              total={state.total}
              onPageChange={(page) => void load(page, state.pageSize)}
              onPageSizeChange={(pageSize) => void load(1, pageSize)}
              pageSizeOptions={MEMBER_PAGE_SIZES}
              label={`根因 ${group.case_id ?? "未归组"} 成员分页`}
            />
          </>
        )}
      </CardContent>
      <AlertDialog
        open={mergeOpen}
        onOpenChange={(next) => {
          if (!membershipBusy) setMergeOpen(next);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>将选中的 {selectedFindingIDs.length} 条发现并入其他根因</AlertDialogTitle>
            <AlertDialogDescription>
              选中的发现会从当前根因移出，并加入所选根因；漏洞、证据与复现记录保持不变。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="flex flex-col gap-1.5">
            <label htmlFor={`merge-target-${group.key}`} className="text-muted-foreground text-xs">
              目标根因
            </label>
            <NativeSelect
              id={`merge-target-${group.key}`}
              className="w-full"
              value={targetCaseID}
              disabled={casesLoading || targetCases.length === 0}
              onChange={(event) => setTargetCaseID(event.target.value)}
            >
              <NativeSelectOption value="">{targetPlaceholder}</NativeSelectOption>
              {targetCases.map((item) => (
                <NativeSelectOption key={item.id} value={String(item.id)}>
                  根因 #{item.id} · {item.vulnclass || "未分类"}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={membershipBusy}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={membershipBusy || !targetCaseID}
              onClick={(event) => {
                event.preventDefault();
                mergeSelected();
              }}
            >
              {membershipBusy ? "合并中…" : "确认并入"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}

export function CaseGroups({
  groups,
  groupPage,
  groupPageSize,
  groupTotal,
  memberRefresh,
  onGroupPageChange,
  onGroupPageSizeChange,
  loadMembers,
  onMembershipChanged,
  ...rowProps
}: CaseGroupsProps) {
  if (groups.length === 0) {
    return (
      <Card>
        <CardContent className="py-12 text-center text-muted-foreground text-sm">没有匹配的发现。</CardContent>
      </Card>
    );
  }
  return (
    <div className="flex flex-col gap-3">
      {groups.map((group) => (
        <CaseGroupCard
          key={group.key}
          group={group}
          memberRefresh={memberRefresh}
          rowProps={rowProps}
          loadMembers={loadMembers}
          onMembershipChanged={onMembershipChanged}
        />
      ))}
      <TablePagination
        page={groupPage}
        pageSize={groupPageSize}
        total={groupTotal}
        onPageChange={onGroupPageChange}
        onPageSizeChange={onGroupPageSizeChange}
        pageSizeOptions={[5, 10, 20]}
        label="根因列表分页"
      />
    </div>
  );
}
