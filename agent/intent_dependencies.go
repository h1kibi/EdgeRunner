package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// EvaluateIntentDependencies is the engine-facing entry point. Resolution itself
// lives in db.ResolveIntentDependencies so planner, worker and scheduler share
// exactly one implementation.
func EvaluateIntentDependencies(d *db.DB, taskID int64, payload json.RawMessage, now time.Time) (db.IntentDependencyStatus, error) {
	return db.ResolveIntentDependencies(d, taskID, payload, now)
}

func (t *ToolSet) intentTaskID() int64 {
	if t == nil {
		return 0
	}
	if t.taskID > 0 {
		return t.taskID
	}
	if t.ts != nil {
		if id, err := t.ts.TaskID(); err == nil {
			return id
		}
	}
	return 0
}

// intentDependencies returns the full dependency state without changing it.
func (t *ToolSet) intentDependencies() actool.CoreTool {
	return t.readExpTool("intent_dependencies",
		"读取一条意图的依赖组解析结果：每组模式（all/any/human）、逐条条件状态（satisfied/unmet/unknown/conflict/expired/waiting_for_human）、原因与人工批准记录。用于确认下游意图为何尚未被领取。",
		obj(map[string]any{"intent_id": intp("意图节点 id")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID int64 `json:"intent_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.IntentID <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNodeWithSources(a.IntentID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if node == nil {
				return actool.Errorf(fmt.Sprintf("意图 %d 不存在", a.IntentID)), nil
			}
			if node.Kind != db.KindIntent {
				return actool.Errorf(fmt.Sprintf("节点 %d 是 %q，不是意图", a.IntentID, node.Kind)), nil
			}
			if node.Inherited {
				return actool.Errorf(fmt.Sprintf("意图 %d 属于关联任务，只读", a.IntentID)), nil
			}
			taskID := t.intentTaskID()
			if taskID <= 0 {
				return actool.Errorf("缺少任务上下文，无法解析依赖"), nil
			}
			status, err := t.ts.ResolveIntentDependencies(taskID, node.Payload, time.Now())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(status)
		})
}

// confirmIntentDependency records an operator approval for one group. The guard
// routes this call through the human approval queue, so the calling model cannot
// clear a human dependency on its own; planners and workers only request review.
func (t *ToolSet) confirmIntentDependency() actool.CoreTool {
	return t.writeExpTool("confirm_intent_dependency",
		"人工确认一条意图依赖组。仅主 Agent 或人工可调用。用于 human 组，或已解析为 waiting_for_human 的组；确认后该意图可在下一轮领取中被调度。",
		obj(map[string]any{
			"intent_id": intp("意图节点 id"),
			"group_id":  str("要确认的依赖组 id"),
			"reason":    str("确认依据或操作说明（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.worker != "mainagent" && t.worker != "human" {
				return actool.Errorf(fmt.Sprintf("确认意图依赖仅允许主 Agent 或人工操作，当前 agent 为 %q", t.worker)), nil
			}
			var a struct {
				IntentID int64  `json:"intent_id"`
				GroupID  string `json:"group_id"`
				Reason   string `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			group, err := ConfirmIntentDependency(t.ts, t.intentTaskID(), a.IntentID, a.GroupID, "", a.Reason)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(group)
		})
}

// ConfirmIntentDependency records one operator approval for a dependency group
// and appends the task-policy audit row. The operator HTTP route and the
// confirm_intent_dependency tool share this write, so both bind the approval to
// the same actor and task boundary. An empty actor is resolved from the approval
// row that matches this intent and group; the caller must then present a real
// operator decision instead of falling back to a literal identity.
func ConfirmIntentDependency(store *db.ExplorationStore, taskID, intentID int64, groupID, actor, note string) (db.IntentDependencyGroupStatus, error) {
	if store == nil {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("数据库不可用")
	}
	if taskID <= 0 {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("缺少任务上下文，无法确认依赖")
	}
	groupID = strings.TrimSpace(groupID)
	if intentID <= 0 || groupID == "" {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("intent_id 和 group_id 必填")
	}
	node, err := store.GetNodeWithSources(intentID)
	if err != nil {
		return db.IntentDependencyGroupStatus{}, err
	}
	if node == nil {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("意图 %d 不存在", intentID)
	}
	if node.Kind != db.KindIntent || node.Inherited {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("节点 %d 不是本任务可操作的意图", intentID)
	}
	status, err := store.ResolveIntentDependencies(taskID, node.Payload, time.Now())
	if err != nil {
		return db.IntentDependencyGroupStatus{}, err
	}
	group := findDependencyGroupStatus(status, groupID)
	if group == nil {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("意图 %d 没有依赖组 %q", intentID, groupID)
	}
	if group.Mode != db.IntentDependencyHuman && group.State != db.IntentDependencyWaitingForHuman {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("依赖组 %q 的模式为 %s、状态为 %s，不需要人工确认", groupID, group.Mode, group.State)
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		recorded, lookupErr := store.LatestAllowedApprovalActor("confirm_intent_dependency", intentID, groupID)
		if lookupErr != nil {
			return db.IntentDependencyGroupStatus{}, fmt.Errorf("读取依赖确认的审批记录失败：%w", lookupErr)
		}
		if recorded == "" {
			return db.IntentDependencyGroupStatus{}, fmt.Errorf("依赖组 %q 缺少操作者审批记录：请先由操作者在审批队列批准本次 confirm_intent_dependency（意图 %d，依赖组 %s），再重试", groupID, intentID, groupID)
		}
		actor = recorded
	}
	var stored struct {
		Approvals map[string]db.IntentDependencyApproval `json:"dependency_approvals"`
	}
	if len(node.Payload) > 0 {
		if err := json.Unmarshal(node.Payload, &stored); err != nil {
			return db.IntentDependencyGroupStatus{}, fmt.Errorf("读取依赖批准记录失败：%v", err)
		}
	}
	if stored.Approvals == nil {
		stored.Approvals = map[string]db.IntentDependencyApproval{}
	}
	before := []string{}
	if previous, ok := stored.Approvals[groupID]; ok && strings.TrimSpace(previous.Actor) != "" {
		before = append(before, strings.TrimSpace(previous.Actor))
	}
	stored.Approvals[groupID] = db.IntentDependencyApproval{
		Actor: actor,
		At:    time.Now().UTC().Format(time.RFC3339),
		Note:  strings.TrimSpace(note),
	}
	if err := store.UpdateIntentPayloadFields(intentID, map[string]any{
		"dependency_approvals":       stored.Approvals,
		"dependency_wait_until_unix": 0,
	}); err != nil {
		return db.IntentDependencyGroupStatus{}, err
	}
	reason := strings.TrimSpace(note)
	if reason == "" {
		reason = fmt.Sprintf("操作者 %s 确认意图 %d 的依赖组 %s", actor, intentID, groupID)
	}
	if err := store.AppendTaskPolicyChange(taskID, "intent_dependency_confirmed", actor, reason, before, []string{actor}); err != nil {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("依赖已确认，但写入授权变更审计失败：%w", err)
	}
	updated, err := store.GetNodeWithSources(intentID)
	if err != nil {
		return db.IntentDependencyGroupStatus{}, err
	}
	if updated == nil {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("确认后意图 %d 不存在", intentID)
	}
	status, err = store.ResolveIntentDependencies(taskID, updated.Payload, time.Now())
	if err != nil {
		return db.IntentDependencyGroupStatus{}, err
	}
	group = findDependencyGroupStatus(status, groupID)
	if group == nil {
		return db.IntentDependencyGroupStatus{}, fmt.Errorf("确认后找不到依赖组 %q", groupID)
	}
	return *group, nil
}

func findDependencyGroupStatus(status db.IntentDependencyStatus, groupID string) *db.IntentDependencyGroupStatus {
	for i := range status.Groups {
		if status.Groups[i].ID == groupID {
			return &status.Groups[i]
		}
	}
	return nil
}
