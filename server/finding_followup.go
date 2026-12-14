package server

import (
	"context"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// queueConfirmedFollowup handles continuation after explicit confirmation.
// Evidence-quote matching never calls this path: matching text only proves the
// quoted bytes exist in a source, not that the vulnerability is real.
func (s *Server) queueConfirmedFollowup(ctx context.Context, finding *db.DBFinding) {
	if s == nil || s.m == nil || finding == nil || finding.TaskID == nil {
		return
	}
	task, ok := s.m.Task(strconv.FormatInt(*finding.TaskID, 10))
	if !ok || task == nil || task.Store == nil {
		return
	}
	ts := agent.NewToolSet(task.Store, "triage")
	ts.SetTaskID(*finding.TaskID)
	//续跳必须与外层任务遵守同一组边界：open意图上限、资产拦截与目标收口。
	//裸 triage ToolSet没有这些上下文，多资产 finding还会被误判为多主机。
	openCap := 2 * s.m.Workers()
	if s.engine != nil {
		if n := s.engine.TaskWorkerCount(task.ID); n > 0 {
			openCap = 2 * n
		}
	}
	ts.SetOpenIntentCap(openCap)
	if as := s.m.Assets(); as != nil {
		ts.SetAssetStore(as, as.Companies())
	}
	ts.QueueConfirmedFollowup(ctx, finding)
}
