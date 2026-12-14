package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// recordIntentDependencyApproval writes the operator decision the guard records
// when it routes confirm_intent_dependency through the approval queue. The tool
// body must match the intent and group so the confirmation binds to this call.
func recordIntentDependencyApproval(t *testing.T, d *db.DB, task *db.Task, intentID int64, groupID, operator string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"intent_id": intentID, "group_id": groupID})
	if err != nil {
		t.Fatal(err)
	}
	id, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "mainagent",
		"confirm_intent_dependency", body, "确认意图依赖需要操作者批准")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := d.ResolveIntercept(id, "allowed", "allow", "人工允许执行", operator)
	if err != nil || !ok {
		t.Fatalf("record approval: ok=%v err=%v", ok, err)
	}
}

func intentDependencyToolSet(t *testing.T, worker string) (*db.DB, *db.Task, *ToolSet) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("intent dependency tools", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), worker)
	ts.SetTaskID(task.ID)
	return d, task, ts
}

func addTestIntent(t *testing.T, ts *ToolSet, body map[string]any) int64 {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.addIntent().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("add_intent rejected: %s", text)
	}
	var id int64
	if _, err := fmt.Sscanf(text, "intent created: %d", &id); err != nil || id <= 0 {
		t.Fatalf("unexpected add_intent output %q: %v", text, err)
	}
	return id
}

func TestAddIntentPersistsGoalAndDependencies(t *testing.T) {
	d, task, ts := intentDependencyToolSet(t, "planner")
	goalID, err := d.Exploration(task.ExplorationID).AddNode(db.KindGoal, map[string]any{"text": "reach objective"}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentID := addTestIntent(t, ts, map[string]any{
		"summary":  "stage two",
		"goal_ids": []int64{goalID},
		"depends_on": []db.IntentDependencyGroup{{
			ID: "step-one", Mode: db.IntentDependencyAll,
			Refs: []string{fmt.Sprintf("goal:%d", goalID)},
		}},
	})
	node, err := d.Exploration(task.ExplorationID).GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	route := db.ParseIntentRoute(node)
	if len(route.GoalIDs) != 1 || route.GoalIDs[0] != goalID {
		t.Fatalf("goal_ids = %v", route.GoalIDs)
	}
	if len(route.Dependencies) != 1 || route.Dependencies[0].ID != "step-one" ||
		route.Dependencies[0].Mode != db.IntentDependencyAll {
		t.Fatalf("depends_on = %+v", route.Dependencies)
	}
}

func TestAddIntentPersistsRisk(t *testing.T) {
	d, task, ts := intentDependencyToolSet(t, "planner")
	intentID := addTestIntent(t, ts, map[string]any{
		"summary": "high-impact write path",
		"risk":    IntentRiskHigh,
	})
	node, err := d.Exploration(task.ExplorationID).GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if risk := db.ParseIntentRoute(node).Risk; risk != IntentRiskHigh {
		t.Fatalf("risk = %q", risk)
	}
	compact := compactIntents([]*db.Node{node}, nil, nil, nil)
	if len(compact) != 1 || compact[0]["risk"] != IntentRiskHigh {
		t.Fatalf("compact intent risk = %#v", compact)
	}

	raw, _ := json.Marshal(map[string]any{"summary": "bad risk", "risk": "critical"})
	res, err := ts.addIntent().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "risk") {
		t.Fatalf("invalid risk accepted: %s", res.Flatten())
	}
}

func TestAddIntentRejectsInvalidDependencyRef(t *testing.T) {
	_, _, ts := intentDependencyToolSet(t, "planner")
	raw, _ := json.Marshal(map[string]any{
		"summary": "bad ref",
		"depends_on": []db.IntentDependencyGroup{{
			ID: "g", Mode: db.IntentDependencyAll, Refs: []string{"goal:not-a-number"},
		}},
	})
	res, err := ts.addIntent().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "goal") {
		t.Fatalf("invalid ref accepted: %s", res.Flatten())
	}
}

func TestContinuationInheritsDependencies(t *testing.T) {
	d, task, ts := intentDependencyToolSet(t, "planner")
	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "objective"}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	first := addTestIntent(t, ts, map[string]any{
		"summary":  "stage one",
		"goal_ids": []int64{goalID},
		"depends_on": []db.IntentDependencyGroup{{
			ID: "gate", Mode: db.IntentDependencyHuman,
		}},
	})
	if err := store.SetNodeState(first, "done"); err != nil {
		t.Fatal(err)
	}
	second := addTestIntent(t, ts, map[string]any{
		"summary":         "stage one retry variant",
		"continuation_of": first,
	})
	node, err := store.GetNode(second)
	if err != nil {
		t.Fatal(err)
	}
	route := db.ParseIntentRoute(node)
	if len(route.GoalIDs) != 1 || route.GoalIDs[0] != goalID {
		t.Fatalf("inherited goal_ids = %v", route.GoalIDs)
	}
	if len(route.Dependencies) != 1 || route.Dependencies[0].ID != "gate" {
		t.Fatalf("inherited depends_on = %+v", route.Dependencies)
	}
}

func TestCompactIntentsExposesDependencyState(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"summary": "waiting intent",
		"depends_on": []db.IntentDependencyGroup{{
			ID: "gate", Mode: db.IntentDependencyAll, Refs: []string{"goal:1"},
		}},
		"dependency_status": db.IntentDependencyStatus{
			State:  db.IntentDependencyUnmet,
			Reason: "依赖组 gate 等待目标",
			Groups: []db.IntentDependencyGroupStatus{
				{ID: "gate", Mode: db.IntentDependencyAll, State: db.IntentDependencyUnmet},
				{ID: "done", Mode: db.IntentDependencyAll, State: db.IntentDependencySatisfied},
			},
		},
	})
	node := &db.Node{ID: 41, Kind: db.KindIntent, State: "open", Payload: payload}
	out := compactIntents([]*db.Node{node}, nil, nil, nil)
	if len(out) != 1 {
		t.Fatalf("compact output = %+v", out)
	}
	if out[0]["dependency_state"] != db.IntentDependencyUnmet {
		t.Fatalf("dependency_state = %v", out[0]["dependency_state"])
	}
	if out[0]["dependency_reason"] != "依赖组 gate 等待目标" {
		t.Fatalf("dependency_reason = %v", out[0]["dependency_reason"])
	}
	waiting, _ := out[0]["waiting_on"].([]string)
	if len(waiting) != 1 || waiting[0] != "gate" {
		t.Fatalf("waiting_on = %v", out[0]["waiting_on"])
	}
	declared, _ := out[0]["depends_on"].([]map[string]any)
	if len(declared) != 1 || declared[0]["id"] != "gate" || declared[0]["mode"] != db.IntentDependencyAll {
		t.Fatalf("depends_on = %v", out[0]["depends_on"])
	}
}

func TestConfirmIntentDependencyRequiresMainAgent(t *testing.T) {
	d, task, _ := intentDependencyToolSet(t, "mainagent")
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary": "needs MFA",
		"depends_on": []db.IntentDependencyGroup{{
			ID: "mfa", Mode: db.IntentDependencyHuman,
		}},
	}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"intent_id": intentID, "group_id": "mfa", "reason": "operator approved"})
	worker := NewToolSet(store, "worker")
	worker.SetTaskID(task.ID)
	res, err := worker.confirmIntentDependency().Call(context.Background(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("worker confirmed a dependency: %s", res.Flatten())
	}
	const approver = "安全负责人"
	recordIntentDependencyApproval(t, d, task, intentID, "mfa", approver)
	main := NewToolSet(store, "mainagent")
	main.SetTaskID(task.ID)
	res, err = main.confirmIntentDependency().Call(context.Background(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("mainagent confirmation rejected: %s", res.Flatten())
	}
	var group db.IntentDependencyGroupStatus
	if err := json.Unmarshal([]byte(res.Flatten()), &group); err != nil {
		t.Fatal(err)
	}
	// The approver is the operator recorded on the matching approval row, never a
	// literal identity supplied by the tool.
	if !group.Approved || group.State != db.IntentDependencySatisfied || group.ApprovedBy != approver {
		t.Fatalf("confirmed group = %+v", group)
	}
	node, err := store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	status, err := db.ResolveIntentDependencies(d, task.ID, node.Payload, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status.State != db.IntentDependencyReady {
		t.Fatalf("intent not ready after approval: %+v", status)
	}
	var changes []db.TaskPolicyChange
	changes, err = d.ListTaskPolicyChanges(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Kind != "intent_dependency_confirmed" ||
		changes[0].Operator != approver {
		t.Fatalf("confirmation audit = %+v", changes)
	}
}

func TestConfirmIntentDependencyRejectsWithoutApprovalRecord(t *testing.T) {
	d, task, _ := intentDependencyToolSet(t, "mainagent")
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary": "needs MFA",
		"depends_on": []db.IntentDependencyGroup{{
			ID: "mfa", Mode: db.IntentDependencyHuman,
		}},
	}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	main := NewToolSet(store, "mainagent")
	main.SetTaskID(task.ID)
	body, _ := json.Marshal(map[string]any{"intent_id": intentID, "group_id": "mfa"})
	res, err := main.confirmIntentDependency().Call(context.Background(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "审批队列") {
		t.Fatalf("confirmation without an operator decision = %s", res.Flatten())
	}
	node, err := store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(node.Payload), "dependency_approvals") {
		t.Fatalf("rejected confirmation wrote approvals: %s", node.Payload)
	}
}

func TestConfirmIntentDependencyRequiresApprovalForThisGroup(t *testing.T) {
	d, task, _ := intentDependencyToolSet(t, "mainagent")
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary": "needs two approvals",
		"depends_on": []db.IntentDependencyGroup{
			{ID: "mfa", Mode: db.IntentDependencyHuman},
			{ID: "change-window", Mode: db.IntentDependencyHuman},
		},
	}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	// An approval for a different group must not authorize this confirmation.
	recordIntentDependencyApproval(t, d, task, intentID, "change-window", "值班操作者")
	main := NewToolSet(store, "mainagent")
	main.SetTaskID(task.ID)
	body, _ := json.Marshal(map[string]any{"intent_id": intentID, "group_id": "mfa"})
	res, err := main.confirmIntentDependency().Call(context.Background(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "审批队列") {
		t.Fatalf("approval for another group authorized the confirmation: %s", res.Flatten())
	}
	recordIntentDependencyApproval(t, d, task, intentID, "mfa", "安全负责人")
	res, err = main.confirmIntentDependency().Call(context.Background(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("matching approval rejected: %s", res.Flatten())
	}
	var group db.IntentDependencyGroupStatus
	if err := json.Unmarshal([]byte(res.Flatten()), &group); err != nil {
		t.Fatal(err)
	}
	if group.ApprovedBy != "安全负责人" {
		t.Fatalf("approved_by = %q", group.ApprovedBy)
	}
}

func TestIntentRouteWaitReflectsDependencyState(t *testing.T) {
	now := time.Now()
	cases := []struct {
		state string
		want  string
	}{
		{db.IntentDependencyUnmet, RouteWaitDependency},
		{db.IntentDependencyUnknown, RouteWaitDependency},
		{db.IntentDependencyConflict, RouteWaitHumanReview},
		{db.IntentDependencyExpired, RouteWaitDependency},
		{db.IntentDependencyWaitingForHuman, RouteWaitHumanReview},
	}
	for _, tc := range cases {
		payload, _ := json.Marshal(map[string]any{
			"dependency_status": map[string]any{"state": tc.state, "reason": "dependency reason"},
		})
		wait := intentRouteWait(&db.Node{State: "open", Payload: payload}, now)
		if wait.State != tc.want {
			t.Fatalf("%s -> %s, want %s", tc.state, wait.State, tc.want)
		}
	}
}
