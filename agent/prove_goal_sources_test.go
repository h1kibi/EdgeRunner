package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// proveGoalFixture builds an owner task with one direct source task and returns the
// handle, both stores and the owner tool set.
func proveGoalFixture(t *testing.T, name string) (*db.DB, *db.ExplorationStore, *db.ExplorationStore, *ToolSet) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	source, err := d.CreateTask(name+" source", "source goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(source.ID) })
	sourceID := source.ID
	owner, err := d.CreateTaskWithOptions(name+" owner", "owner goal", db.TaskCreateOptions{SourceTaskIDs: []int64{sourceID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(owner.ID) })
	ownerStore := d.Exploration(owner.ExplorationID)
	return d, d.Exploration(source.ExplorationID), ownerStore, NewToolSet(ownerStore, "worker")
}

func addSourceFact(t *testing.T, store *db.ExplorationStore, payload map[string]any) int64 {
	t.Helper()
	id, err := store.AddNode(db.KindFact, payload, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func proveGoal(t *testing.T, ts *ToolSet, goalID, evidenceID int64) string {
	t.Helper()
	res := callWrite(t, ts.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"fixture"}`, goalID, evidenceID))
	return res.Flatten()
}

// Evidence that lives in a live direct source task proves an owner goal: the
// pre-check accepts it, and the commit-time re-validation must too.
func TestProveGoalAcceptsDirectSourceEvidence(t *testing.T) {
	_, source, owner, ts := proveGoalFixture(t, "prove inherited")
	activityID, err := source.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", Summary: "目标服务返回正常响应",
	})
	if err != nil {
		t.Fatal(err)
	}
	inheritableFact := addSourceFact(t, source, map[string]any{
		"fact_type": "claim", "summary": "来源任务已核验目标响应", "source_activity_ids": []int64{activityID},
	})
	recorded, err := source.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: mustTaskID(t, source), ExplorationID: source.ID(), Worker: "worker",
		VulnClass: "RCE", Name: "source finding", Severity: "high",
		Summary: "confirmed source vulnerability", Evidence: "curl -> uid=0",
	})
	if err != nil {
		t.Fatal(err)
	}

	factGoal, err := owner.AddGoal(map[string]any{"text": "source fact goal"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if out := proveGoal(t, ts, factGoal, inheritableFact); !strings.Contains(out, "marked met") {
		t.Fatalf("inheritable source fact rejected: %s", out)
	}
	findingGoal, err := owner.AddGoal(map[string]any{"text": "source finding goal"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if out := proveGoal(t, ts, findingGoal, recorded.NodeID); !strings.Contains(out, "marked met") {
		t.Fatalf("inheritable source finding rejected: %s", out)
	}
	for _, goal := range []int64{factGoal, findingGoal} {
		n, err := owner.GetNode(goal)
		if err != nil || n == nil || n.State != "met" {
			t.Fatalf("goal %d not met: %+v err=%v", goal, n, err)
		}
	}
	// The proves edges live in the OWNER exploration with src ids from the source
	// exploration, which the schema allows (node ids are global).
	edges, err := owner.EdgesTouching([]int64{factGoal, findingGoal})
	if err != nil {
		t.Fatal(err)
	}
	proves := map[int64]int64{}
	for _, e := range edges {
		if e.Rel == db.RelProves {
			proves[e.To] = e.From
		}
	}
	if proves[factGoal] != inheritableFact || proves[findingGoal] != recorded.NodeID {
		t.Fatalf("proves edges missing or mis-keyed: %+v", proves)
	}
}

func TestProveGoalRejectsUnsupportedProvenance(t *testing.T) {
	_, source, owner, ts := proveGoalFixture(t, "proof provenance")
	localID, err := source.AppendActivity(db.Activity{Kind: "tool_result", Tool: "net_context", Summary: "本机路由信息"})
	if err != nil {
		t.Fatal(err)
	}
	targetID, err := source.AppendActivity(db.Activity{Kind: "tool_result", Tool: "http_request", Summary: "目标服务返回正常响应"})
	if err != nil {
		t.Fatal(err)
	}
	failedID, err := source.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", IsError: true, Summary: "context deadline exceeded",
	})
	if err != nil {
		t.Fatal(err)
	}
	finishedID, err := source.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", Summary: "409 invalid_state: already finished",
	})
	if err != nil {
		t.Fatal(err)
	}
	// A local route query is recorded as a normal same-task, same-worker
	// tool_use/tool_result pair. The result only carries the route table, so the
	// tool_use input is the sole place the local command is visible.
	const routeCallID = "local-route-call"
	if _, err := source.AppendActivity(db.Activity{
		Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: routeCallID,
		Summary: `Bash {"command":"ip route"}`, Detail: `{"command":"ip route"}`,
	}); err != nil {
		t.Fatal(err)
	}
	routeResultID, err := source.AppendActivity(db.Activity{
		Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: routeCallID,
		Summary: "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.1 0",
		Detail:  "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.1 0 eth0\n192.168.1.0 0.0.0.0 255.255.255.0 0.0.0.0 192.168.1.10 eth0",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Control: a real target response with a separate ToolUseID must stay usable
	// even while the local diagnostic pair lives in the same source task.
	const targetCallID = "target-probe-call"
	if _, err := source.AppendActivity(db.Activity{
		Worker: "worker", Kind: "tool_use", Tool: "http_request", ToolUseID: targetCallID,
		Summary: `http_request {"method":"GET","url":"http://target/"}`, Detail: `{"method":"GET","url":"http://target/"}`,
	}); err != nil {
		t.Fatal(err)
	}
	targetPairResultID, err := source.AppendActivity(db.Activity{
		Worker: "worker", Kind: "tool_result", Tool: "http_request", ToolUseID: targetCallID,
		Summary: "目标服务返回正常响应", Detail: "HTTP/1.1 200 OK\nserver: fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	local := addSourceFact(t, source, map[string]any{
		"fact_type": "observation", "summary": "环境状态", "source_activity_ids": []int64{localID},
	})
	bookkeepingID, err := source.AppendActivity(db.Activity{Kind: "tool_result", Tool: "record_fact", Summary: "事实已登记"})
	if err != nil {
		t.Fatal(err)
	}
	verified := addSourceFact(t, source, map[string]any{
		"fact_type": "observation", "summary": "已核验目标结果", "source_activity_ids": []int64{targetID},
	})
	// Pairing is scoped to one call identity. A same-id tool_use recorded on a
	// different node or in another exploration must not explain this result.
	const splitNodeCallID = "split-node-call"
	if _, err := source.AppendActivity(db.Activity{
		NodeID: &local, Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: splitNodeCallID,
		Summary: `Bash {"command":"ip route"}`, Detail: `{"command":"ip route"}`,
	}); err != nil {
		t.Fatal(err)
	}
	splitNodeResultID, err := source.AppendActivity(db.Activity{
		Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: splitNodeCallID,
		Summary: "192.168.1.0 0.0.0.0 255.255.255.0", Detail: "static route table",
	})
	if err != nil {
		t.Fatal(err)
	}
	const foreignSourceCallID = "foreign-source-call"
	if _, err := owner.AppendActivity(db.Activity{
		Worker: "worker", Kind: "tool_use", Tool: "Bash", ToolUseID: foreignSourceCallID,
		Summary: `Bash {"command":"ip route"}`, Detail: `{"command":"ip route"}`,
	}); err != nil {
		t.Fatal(err)
	}
	foreignSourceResultID, err := source.AppendActivity(db.Activity{
		Worker: "worker", Kind: "tool_result", Tool: "Bash", ToolUseID: foreignSourceCallID,
		Summary: "192.168.1.0 0.0.0.0 255.255.255.0", Detail: "static route table",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		refs map[string]any
		want string
	}{
		{"activity ref", map[string]any{"evidence_refs": []string{fmt.Sprintf("activity:%d", localID)}}, "open"},
		{"node ref", map[string]any{"evidence_refs": []string{fmt.Sprintf("node:%d", local)}}, "open"},
		{"observation id", map[string]any{"observation_ids": []int64{local}}, "open"},
		{"claim id", map[string]any{"claim_ids": []int64{local}}, "open"},
		{"failed source", map[string]any{"source_activity_ids": []int64{failedID}}, "open"},
		{"environment terminated", map[string]any{"source_activity_ids": []int64{finishedID}}, "open"},
		{"shutdown fact", map[string]any{
			"detail": "409 INVALID_STATE: Already Finished", "source_activity_ids": []int64{targetID},
		}, "open"},
		{"local bookkeeping", map[string]any{"source_activity_ids": []int64{bookkeepingID}}, "open"},
		{"paired local route diagnosis", map[string]any{"source_activity_ids": []int64{routeResultID}}, "open"},
		{"same call id on another node", map[string]any{"source_activity_ids": []int64{splitNodeResultID}}, "met"},
		{"same call id in another exploration", map[string]any{"source_activity_ids": []int64{foreignSourceResultID}}, "met"},
		{"target response with separate tool use id", map[string]any{"source_activity_ids": []int64{targetPairResultID}}, "met"},
		{"local diagnosis does not mask target response", map[string]any{
			"source_activity_ids": []int64{routeResultID, targetPairResultID},
		}, "met"},
		{"valid indirect observation", map[string]any{"observation_ids": []int64{verified}}, "met"},
		{"bare reference", map[string]any{"evidence_refs": []string{"traffic:missing"}}, "open"},
		{"no provenance", map[string]any{}, "open"},
		{"independent target result", map[string]any{
			"observation_ids": []int64{local}, "source_activity_ids": []int64{targetID},
		}, "met"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.refs["fact_type"], tc.refs["summary"] = "claim", "目标状态"
			evidenceID := addSourceFact(t, source, tc.refs)
			goalID, err := owner.AddGoal(map[string]any{"text": "fixture"}, "planner")
			if err != nil {
				t.Fatal(err)
			}
			out := proveGoal(t, ts, goalID, evidenceID)
			goal, err := owner.GetNode(goalID)
			if err != nil || goal == nil || goal.State != tc.want {
				t.Fatalf("goal = %+v, err = %v, want state %q; prove_goal returned %s", goal, err, tc.want, out)
			}
		})
	}
}

// The in-transaction re-validation rejects source evidence the pre-check could not
// see change: a non-source node, a sensitive fact, a checkpoint, a verifying finding
// and a finding whose confirmation was bound to an older evidence version.
func TestProveGoalTxRejectsUnusableSourceEvidence(t *testing.T) {
	d, source, owner, _ := proveGoalFixture(t, "prove inherited reject")

	other, err := d.CreateTask("unrelated evidence", "no relation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	nonSourceFact, err := d.Exploration(other.ExplorationID).AddNode(db.KindFact,
		map[string]any{"fact_type": "claim", "summary": "unrelated"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	sensitive := addSourceFact(t, source, map[string]any{"fact_type": "claim", "summary": "token", "sensitivity": "token"})
	checkpoint := addSourceFact(t, source, map[string]any{"fact_type": "checkpoint", "summary": "bookkeeping"})
	verifying, err := source.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: mustTaskID(t, source), ExplorationID: source.ID(), Worker: "worker",
		VulnClass: "SSRF", Name: "verifying", Severity: "medium",
		Summary: "text only", Evidence: "screenshot", TriageState: "verifying",
	})
	if err != nil {
		t.Fatal(err)
	}
	stale, err := source.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: mustTaskID(t, source), ExplorationID: source.ID(), Worker: "worker",
		VulnClass: "XXE", Name: "stale", Severity: "medium",
		Summary: "confirmed then evidence moved", Evidence: "curl -> file read",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Confirmation bound to version 1 while the evidence is at version 2: the verdict
	// judged evidence that no longer exists.
	if _, err := d.Exec(`UPDATE exploration_nodes SET payload = payload ||
'{"triage_state":"confirmed","triage_evidence_version":1,"evidence_version":2}'::jsonb WHERE id=$1`, stale.NodeID); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		id   int64
	}{
		{"non-source fact", nonSourceFact},
		{"sensitive source fact", sensitive},
		{"checkpoint source fact", checkpoint},
		{"verifying source finding", verifying.NodeID},
		{"stale-version source finding", stale.NodeID},
	}
	for _, tc := range cases {
		goal, err := owner.AddGoal(map[string]any{"text": "rejected " + tc.name}, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.ProveGoalCheckedWithInheritance(goal, tc.id, validateGoalProof); err == nil {
			t.Fatalf("%s was accepted inside the prove transaction", tc.name)
		}
		n, err := owner.GetNode(goal)
		if err != nil || n == nil {
			t.Fatalf("%s: read goal: %v", tc.name, err)
		}
		if n.State == "met" {
			t.Fatalf("%s marked the goal met without an evidence edge", tc.name)
		}
	}
}

// VerifiedDeliveries counts one proves edge per piece of verified evidence, and
// the bulk task metrics expose the same count without a per-task query.
func TestVerifiedDeliveriesCountsProvesEdges(t *testing.T) {
	d, source, owner, ts := proveGoalFixture(t, "verified deliveries")
	if n, err := owner.VerifiedDeliveries(); err != nil || n != 0 {
		t.Fatalf("fresh exploration deliveries = %d, err=%v", n, err)
	}
	freshMetrics, err := d.TaskListMetricsAll()
	if err != nil {
		t.Fatal(err)
	}
	if metric := freshMetrics[owner.ID()]; metric.VerifiedDeliveries != 0 {
		t.Fatalf("fresh bulk deliveries = %d", metric.VerifiedDeliveries)
	}
	activityID, err := source.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", Summary: "目标服务返回正常响应",
	})
	if err != nil {
		t.Fatal(err)
	}
	firstEvidence := addSourceFact(t, source, map[string]any{
		"fact_type": "claim", "summary": "第一条已核验目标结果", "source_activity_ids": []int64{activityID},
	})
	secondEvidence := addSourceFact(t, source, map[string]any{
		"fact_type": "claim", "summary": "第二条已核验目标结果", "source_activity_ids": []int64{activityID},
	})
	firstGoal, err := owner.AddGoal(map[string]any{"text": "第一个目标"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	secondGoal, err := owner.AddGoal(map[string]any{"text": "第二个目标"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ goal, evidence int64 }{
		{firstGoal, firstEvidence},
		{secondGoal, secondEvidence},
	} {
		if out := proveGoal(t, ts, tc.goal, tc.evidence); !strings.Contains(out, "marked met") {
			t.Fatalf("goal %d not proven: %s", tc.goal, out)
		}
	}
	if n, err := owner.VerifiedDeliveries(); err != nil || n != 2 {
		t.Fatalf("deliveries after two proofs = %d, err=%v", n, err)
	}
	metrics, err := d.TaskListMetricsAll()
	if err != nil {
		t.Fatal(err)
	}
	metric, ok := metrics[owner.ID()]
	if !ok || metric.VerifiedDeliveries != 2 {
		t.Fatalf("bulk metric deliveries = %+v (found=%v)", metric, ok)
	}
}

// An open-ended goal cannot be completed by one delivery: the prove transaction
// keeps the node open, records the proves edge and marks the payload partial. A
// normal goal with the same kind of evidence still becomes met.
func TestProveOpenEndedGoalStaysOpenAndMarksPartial(t *testing.T) {
	d, source, owner, _ := proveGoalFixture(t, "open ended proof")
	activityID, err := source.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", Summary: "目标服务返回正常响应",
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence := addSourceFact(t, source, map[string]any{
		"fact_type": "claim", "summary": "已核验目标结果", "source_activity_ids": []int64{activityID},
	})
	openGoal, err := owner.AddGoal(map[string]any{"text": "尽可能多地收集目标信息"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.ProveGoalCheckedWithInheritance(openGoal, evidence, validateGoalProof); err != nil {
		t.Fatalf("prove open-ended goal: %v", err)
	}
	goal, err := owner.GetNode(openGoal)
	if err != nil || goal == nil {
		t.Fatalf("read open-ended goal: %v", err)
	}
	if goal.State != "open" {
		t.Fatalf("open-ended goal state=%q, want open", goal.State)
	}
	var payload struct {
		GoalStatus string `json:"goal_status"`
	}
	if err := json.Unmarshal(goal.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.GoalStatus != "partial" {
		t.Fatalf("open-ended goal payload goal_status=%q, want partial", payload.GoalStatus)
	}
	if n, err := owner.VerifiedDeliveries(); err != nil || n != 1 {
		t.Fatalf("open-ended deliveries=%d, want 1 (err=%v)", n, err)
	}
	metrics, err := d.TaskListMetricsAll()
	if err != nil {
		t.Fatal(err)
	}
	metric := metrics[owner.ID()]
	if metric.Goals.Total != 1 || metric.Goals.Met != 0 || metric.VerifiedDeliveries != 1 {
		t.Fatalf("open-ended task metrics=%+v, want total=1 met=0 deliveries=1", metric)
	}

	normalGoal, err := owner.AddGoal(map[string]any{"text": "普通目标"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.ProveGoalCheckedWithInheritance(normalGoal, evidence, validateGoalProof); err != nil {
		t.Fatalf("prove normal goal: %v", err)
	}
	proved, err := owner.GetNode(normalGoal)
	if err != nil || proved == nil || proved.State != "met" {
		t.Fatalf("normal goal=%+v err=%v, want state met", proved, err)
	}
}

func TestProveGoalToolReportsOpenEndedPartial(t *testing.T) {
	_, source, owner, ts := proveGoalFixture(t, "open ended tool")
	activityID, err := source.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", Summary: "目标服务返回正常响应",
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence := addSourceFact(t, source, map[string]any{
		"fact_type": "claim", "summary": "已核验目标结果", "source_activity_ids": []int64{activityID},
	})
	goal, err := owner.AddGoal(map[string]any{"text": "尽可能多收集目标信息"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	out := proveGoal(t, ts, goal, evidence)
	if !strings.Contains(out, "partial") || strings.Contains(out, "marked met") {
		t.Fatalf("open-ended tool response = %q", out)
	}
	node, err := owner.GetNode(goal)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("open-ended goal = %+v, err=%v, want open", node, err)
	}
}

// mustTaskID resolves the live task id bound to an exploration.
func mustTaskID(t *testing.T, store *db.ExplorationStore) int64 {
	t.Helper()
	id, err := store.TaskID()
	if err != nil || id <= 0 {
		t.Fatalf("task id for exploration %d: %d err=%v", store.ID(), id, err)
	}
	return id
}
