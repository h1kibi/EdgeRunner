"use client";

import * as React from "react";

import { ChevronLeftIcon, ChevronRightIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  CyberspaceCandidate,
  CyberspaceCandidatePage,
  CyberspaceCandidateStatus,
  CyberspaceProvidersStatus,
  CyberspaceQueryUsage,
  CyberspaceSource,
} from "@/lib/types";

const PAGE_SIZE = 20;

const PROVIDERS: { value: CyberspaceSource; label: string }[] = [
  { value: "fofa", label: "FOFA" },
  { value: "shodan", label: "Shodan" },
  { value: "hunter", label: "Hunter" },
  { value: "daydaymap", label: "DayDayMap" },
  { value: "censys", label: "Censys" },
];

const STATUS_LABEL: Record<CyberspaceCandidateStatus, string> = {
  pending: "待确认",
  auto_accepted: "自动接受",
  approved: "已批准",
  rejected: "已拒绝",
};

const STATUS_VARIANT: Record<CyberspaceCandidateStatus, "default" | "secondary" | "outline" | "destructive"> = {
  pending: "outline",
  auto_accepted: "default",
  approved: "secondary",
  rejected: "destructive",
};

const KIND_LABEL: Record<CyberspaceCandidate["kind"], string> = {
  subdomain: "子域",
  ip: "直连地址",
  service: "服务",
  related_ip: "关联地址",
};

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string" && item !== "") : [];
}

function evidenceSummary(candidate: CyberspaceCandidate): string {
  const ownership = candidate.ownership_evidence;
  const dns = candidate.dns_evidence;
  const certificate = text(ownership.certificate) || text(ownership.certificate_subject);
  const parts = [
    certificate,
    text(ownership.asn),
    text(ownership.org),
    dns.cdn === true ? "CDN/WAF" : "",
    strings(dns.cname).length > 0 ? `CNAME ${strings(dns.cname).join(", ")}` : "",
    strings(dns.addresses).length > 0 ? `A/AAAA ${strings(dns.addresses).join(", ")}` : "",
  ].filter(Boolean);
  return parts.length > 0 ? parts.join(" · ") : "—";
}

export function CyberspacePanel({ taskId }: { taskId: string }) {
  const [status, setStatus] = React.useState<CyberspaceProvidersStatus | null>(null);
  const [usage, setUsage] = React.useState<CyberspaceQueryUsage | null>(null);
  const [provider, setProvider] = React.useState<CyberspaceSource>("fofa");
  const [query, setQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<CyberspaceCandidateStatus | "">("");
  const [page, setPage] = React.useState(1);
  const [data, setData] = React.useState<CyberspaceCandidatePage | null>(null);
  const [searching, setSearching] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [refreshVersion, setRefreshVersion] = React.useState(0);
  const [decision, setDecision] = React.useState<{
    candidate: CyberspaceCandidate;
    action: "approve" | "reject";
  } | null>(null);
  const [reason, setReason] = React.useState("");
  const [deciding, setDeciding] = React.useState(false);

  const refresh = React.useCallback(() => setRefreshVersion((value) => value + 1), []);

  React.useEffect(() => {
    let disposed = false;
    api
      .cyberspaceStatus(taskId)
      .then((result) => {
        if (disposed) return;
        setStatus(result);
        setUsage(result.usage ?? null);
      })
      .catch((e) => {
        if (!disposed) setError((e as Error).message);
      });
    return () => {
      disposed = true;
    };
  }, [taskId]);

  React.useEffect(() => {
    void refreshVersion; // Reload after a search or candidate decision.
    let disposed = false;
    setLoading(true);
    api
      .cyberspaceCandidates(taskId, { status: statusFilter, page, pageSize: PAGE_SIZE })
      .then((result) => {
        if (disposed) return;
        setData(result);
        setError("");
      })
      .catch((e) => {
        if (!disposed) setError((e as Error).message);
      })
      .finally(() => {
        if (!disposed) setLoading(false);
      });
    return () => {
      disposed = true;
    };
  }, [taskId, statusFilter, page, refreshVersion]);

  React.useEffect(() => {
    if (decision) setReason("");
  }, [decision]);

  async function search() {
    setSearching(true);
    try {
      const result = await api.cyberspaceSearch(taskId, {
        provider,
        query: query.trim(),
        page: 1,
        page_size: PAGE_SIZE,
      });
      toast.success(
        `单次返回 ${result.fetched} 条，保存 ${result.saved} 条（自动接受 ${result.auto_accepted}，待确认 ${result.pending}）`,
      );
      setUsage(result.usage ?? null);
      setPage(1);
      refresh();
    } catch (e) {
      toast.error(`CyberMap 检索失败：${(e as Error).message}`);
    } finally {
      setSearching(false);
    }
  }

  async function submitDecision() {
    if (!decision) return;
    if (decision.action === "reject" && reason.trim() === "") return;
    setDeciding(true);
    try {
      if (decision.action === "approve") {
        await api.cyberspaceApprove(taskId, decision.candidate.id, reason.trim());
        toast.success("候选已批准；未创建资产或意图");
      } else {
        await api.cyberspaceReject(taskId, decision.candidate.id, reason.trim());
        toast.success("候选已拒绝");
      }
      setDecision(null);
      refresh();
    } catch (e) {
      toast.error(`候选处置失败：${(e as Error).message}`);
    } finally {
      setDeciding(false);
    }
  }

  const configured = status?.configured ?? false;
  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>CyberMap 候选读取失败：{error}</AlertDescription>
        </Alert>
      ) : null}

      {!status ? <Skeleton className="h-24 w-full" /> : null}
      {status && !configured ? (
        <Card>
          <CardHeader>
            <CardTitle>CyberMap 测绘候选</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-sm">
            <p>未配置 CyberMap 服务，不会发起检索请求。</p>
            <p className="text-muted-foreground">
              在 <code className="rounded bg-muted px-1 py-0.5">config.json</code> 填写{" "}
              <code className="rounded bg-muted px-1 py-0.5">cybermap.base_url</code> 与{" "}
              <code className="rounded bg-muted px-1 py-0.5">cybermap.token</code>，或设置环境变量{" "}
              <code className="rounded bg-muted px-1 py-0.5">CYBERMAP_BASE_URL</code> 与{" "}
              <code className="rounded bg-muted px-1 py-0.5">CYBERMAP_SERVICE_TOKEN</code>，重启后生效。
            </p>
          </CardContent>
        </Card>
      ) : null}
      {status && configured ? (
        <Card>
          <CardHeader>
            <CardTitle>CyberMap 测绘候选</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center gap-2">
            <Select value={provider} onValueChange={(value) => setProvider(value as CyberspaceSource)}>
              <SelectTrigger size="sm" className="w-32" aria-label="空间搜索引擎">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PROVIDERS.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder={
                provider === "censys"
                  ? "输入 IP，例如 1.2.3.4；留空用任务范围内 IP"
                  : "留空按任务范围检索，或输入根域/查询"
              }
              className="min-w-48 flex-1"
              onKeyDown={(event) => {
                if (event.key === "Enter" && !searching) void search();
              }}
            />
            <Button size="sm" onClick={() => void search()} disabled={searching}>
              <SearchIcon data-icon="inline-start" />
              {searching ? "搜索中" : "搜索"}
            </Button>
          </CardContent>
          {usage && usage.queries > 0 ? (
            <p className="px-6 pb-4 text-muted-foreground text-xs">
              累计查询 {usage.queries} 次 · 成功 {usage.success} · 失败 {usage.errors} · 超时 {usage.timeouts} · 限流{" "}
              {usage.rate_limited} · 额度耗尽 {usage.quota_exhausted ?? 0} · 最近单次返回 {usage.last_result_count ?? 0}{" "}
              条{usage.last_duration_ms ? ` · ${usage.last_duration_ms} ms` : ""}
            </p>
          ) : null}
        </Card>
      ) : null}

      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2">
          <CardTitle>候选{data ? ` · ${total}` : ""}</CardTitle>
          <Select
            value={statusFilter || "all"}
            onValueChange={(value) => {
              setStatusFilter(value === "all" ? "" : (value as CyberspaceCandidateStatus));
              setPage(1);
            }}
          >
            <SelectTrigger size="sm" className="w-28" aria-label="候选状态">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部状态</SelectItem>
              {Object.entries(STATUS_LABEL).map(([value, label]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>来源</TableHead>
                <TableHead>目标</TableHead>
                <TableHead>服务/端口</TableHead>
                <TableHead>归属证据</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>原因</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(data?.items ?? []).map((candidate) => (
                <TableRow key={candidate.id}>
                  <TableCell>
                    <Badge variant="outline">{candidate.source.toUpperCase()}</Badge>
                  </TableCell>
                  <TableCell className="max-w-56">
                    <div className="break-all font-mono text-xs">{candidate.target}</div>
                    <div className="text-muted-foreground text-xs">
                      {KIND_LABEL[candidate.kind]}
                      {candidate.root_domain ? ` · ${candidate.root_domain}` : ""}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-56">
                    <div className="break-words text-xs">{candidate.service || "—"}</div>
                    <div className="text-muted-foreground text-xs">
                      {candidate.ip || "—"}
                      {candidate.port ? `:${candidate.port}` : ""}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-64">
                    <div
                      className="line-clamp-3 break-words text-xs"
                      title={JSON.stringify({
                        ownership_evidence: candidate.ownership_evidence,
                        dns_evidence: candidate.dns_evidence,
                      })}
                    >
                      {evidenceSummary(candidate)}
                    </div>
                  </TableCell>
                  <TableCell>
                    <Badge variant={STATUS_VARIANT[candidate.status]}>{STATUS_LABEL[candidate.status]}</Badge>
                  </TableCell>
                  <TableCell className="max-w-56">
                    <div className="line-clamp-3 break-words text-xs">{candidate.reason || "—"}</div>
                  </TableCell>
                  <TableCell>
                    <div className="flex justify-end gap-1">
                      {candidate.status !== "approved" && candidate.status !== "rejected" ? (
                        <>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setDecision({ candidate, action: "approve" })}
                          >
                            批准
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setDecision({ candidate, action: "reject" })}
                          >
                            拒绝
                          </Button>
                        </>
                      ) : null}
                    </div>
                  </TableCell>
                </TableRow>
              ))}
              {!loading && (data?.items.length ?? 0) === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-center text-muted-foreground text-sm">
                    暂无候选
                  </TableCell>
                </TableRow>
              ) : null}
            </TableBody>
          </Table>
        </CardContent>
        {total > PAGE_SIZE ? (
          <CardFooter className="justify-between gap-2">
            <Button
              variant="outline"
              size="icon-sm"
              aria-label="上一页候选"
              disabled={page <= 1}
              onClick={() => setPage(page - 1)}
            >
              <ChevronLeftIcon />
            </Button>
            <span className="text-muted-foreground text-xs">
              第 {page} / {pageCount} 页
            </span>
            <Button
              variant="outline"
              size="icon-sm"
              aria-label="下一页候选"
              disabled={page >= pageCount}
              onClick={() => setPage(page + 1)}
            >
              <ChevronRightIcon />
            </Button>
          </CardFooter>
        ) : null}
      </Card>

      <Dialog open={decision !== null} onOpenChange={(open) => !open && setDecision(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{decision?.action === "approve" ? "批准候选" : "拒绝候选"}</DialogTitle>
            <DialogDescription className="break-all">
              {decision?.candidate.target}
              {decision?.action === "approve" ? "；批准只修改候选状态，不创建资产或意图。" : ""}
            </DialogDescription>
          </DialogHeader>
          <Textarea
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder={decision?.action === "reject" ? "填写拒绝原因" : "填写处置原因（可选）"}
            rows={3}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setDecision(null)} disabled={deciding}>
              取消
            </Button>
            <Button
              onClick={() => void submitDecision()}
              disabled={deciding || (decision?.action === "reject" && reason.trim() === "")}
            >
              {deciding ? "提交中" : "确认"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
