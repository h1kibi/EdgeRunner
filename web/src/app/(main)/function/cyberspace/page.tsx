"use client";

import * as React from "react";

import { useRouter, useSearchParams } from "next/navigation";

import { RadarIcon } from "lucide-react";

import { PanelTitle } from "@/components/panel-title";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

import { CyberspacePanel } from "./_components/cyberspace-panel";

function taskLabel(task: Task): string {
  const name = task.name?.trim() || task.description.trim() || task.goal.trim() || "未命名任务";
  return `#${task.id} · ${name}`;
}

function CyberspacePageInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [requestedTask] = React.useState(() => searchParams.get("task")?.trim() ?? "");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState(requestedTask);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .tasks()
      .then(({ tasks: list, active }) => {
        if (!alive) return;
        setTasks(list);
        setTaskId((current) => {
          const preferred = current || requestedTask;
          if (preferred && list.some((task) => task.id === preferred)) return preferred;
          if (active && list.some((task) => task.id === active)) return active;
          return list[0]?.id ?? "";
        });
        setError("");
      })
      .catch((e) => {
        if (alive) setError((e as Error).message);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [requestedTask]);

  const selectedTask = tasks.find((task) => task.id === taskId);

  const selectTask = (nextTaskId: string) => {
    setTaskId(nextTaskId);
    const params = new URLSearchParams(searchParams.toString());
    params.set("task", nextTaskId);
    router.replace(`/function/cyberspace?${params.toString()}`, { scroll: false });
  };

  let content: React.ReactNode;
  if (loading) {
    content = <Skeleton className="h-28 w-full" />;
  } else if (!taskId) {
    content = (
      <Card>
        <CardContent className="py-16 text-center text-muted-foreground text-sm">
          暂无任务，先在「佣兵委托」中创建任务。
        </CardContent>
      </Card>
    );
  } else {
    content = <CyberspacePanel key={taskId} taskId={taskId} />;
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex items-center gap-2">
        <RadarIcon className="h-5 w-5 text-muted-foreground" />
        <PanelTitle module="cyberspace" />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Label htmlFor="cyberspace-task" className="text-muted-foreground text-xs">
          任务
        </Label>
        <Select value={taskId} onValueChange={selectTask} disabled={loading || tasks.length === 0}>
          <SelectTrigger id="cyberspace-task" size="sm" className="w-full sm:w-80">
            <SelectValue placeholder={loading ? "加载任务…" : "选择任务"} />
          </SelectTrigger>
          <SelectContent>
            {tasks.map((task) => (
              <SelectItem key={task.id} value={task.id}>
                {taskLabel(task)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {selectedTask?.goal ? (
          <span className="min-w-0 max-w-full truncate text-muted-foreground text-xs" title={selectedTask.goal}>
            {selectedTask.goal}
          </span>
        ) : null}
      </div>

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>任务列表读取失败：{error}</AlertDescription>
        </Alert>
      ) : null}

      {content}
    </div>
  );
}

export default function CyberspacePage() {
  return (
    <React.Suspense fallback={null}>
      <CyberspacePageInner />
    </React.Suspense>
  );
}
