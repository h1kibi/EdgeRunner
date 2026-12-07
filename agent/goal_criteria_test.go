package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func provenEvidence(t *testing.T, source *db.ExplorationStore, summary string) int64 {
	t.Helper()
	activityID, err := source.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", Summary: "目标服务返回正常响应",
	})
	if err != nil {
		t.Fatal(err)
	}
	return addSourceFact(t, source, map[string]any{
		"fact_type": "claim", "summary": summary, "source_activity_ids": []int64{activityID},
	})
}

func readGoalState(t *testing.T, owner *db.ExplorationStore, id int64) db.GoalState {
	t.Helper()
	node, err := owner.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("read goal %d: %v", id, err)
	}
	return db.ParseGoalState(node.Payload)
}

func proveGoalCriterion(t *testing.T, ts *ToolSet, goalID, evidenceID int64, criterionID string) string {
	t.Helper()
	input := fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"fixture"}`, goalID, evidenceID)
	if criterionID != "" {
		input = fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"criterion_id":%q,"reason":"fixture"}`, goalID, evidenceID, criterionID)
	}
	return callWrite(t, ts.proveGoal(), input).Flatten()
}

func TestProveGoalRejectsEnvironmentTermination(t *testing.T) {
	_, source, owner, ts := proveGoalFixture(t, "environment termination")
	evidence := provenEvidence(t, source, "环境已整体停止，平台返回 409，无可抢救 flag")
	goal, err := owner.AddGoal(map[string]any{"text": "拿到题目 flag"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	out := proveGoalCriterion(t, ts, goal, evidence, "")
	if !strings.Contains(out, "不能证明目标") {
		t.Fatalf("environment termination accepted: %s", out)
	}
	node, err := owner.GetNode(goal)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("goal state=%+v err=%v, want open", node, err)
	}
}

func TestProveOpenEndedGoalCountsUniqueDeliveries(t *testing.T) {
	_, source, owner, ts := proveGoalFixture(t, "open ended deliveries")
	first := provenEvidence(t, source, "第一条已核验交付")
	second := provenEvidence(t, source, "第二条已核验交付")
	goal, err := ts.addOneGoal(goalItem{Text: "尽可能多地收集目标信息", Kind: db.GoalKindOpenEnded})
	if err != nil {
		t.Fatal(err)
	}
	if out := proveGoalCriterion(t, ts, goal, first, ""); !strings.Contains(out, "partial") {
		t.Fatalf("first delivery response = %q", out)
	}
	state := readGoalState(t, owner, goal)
	if state.VerifiedDeliveries != 1 || state.GoalStatus != db.GoalStatusPartial {
		t.Fatalf("after first delivery = %+v, want count=1 partial", state)
	}
	if out := proveGoalCriterion(t, ts, goal, first, ""); !strings.Contains(out, "partial") {
		t.Fatalf("duplicate delivery response = %q", out)
	}
	if state := readGoalState(t, owner, goal); state.VerifiedDeliveries != 1 {
		t.Fatalf("duplicate evidence incremented count: %+v", state)
	}
	if out := proveGoalCriterion(t, ts, goal, second, ""); !strings.Contains(out, "verified_deliveries=2") {
		t.Fatalf("second delivery response = %q", out)
	}
	node, err := owner.GetNode(goal)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("open-ended goal state=%+v err=%v, want open", node, err)
	}
	if state := readGoalState(t, owner, goal); state.VerifiedDeliveries != 2 {
		t.Fatalf("verified deliveries = %d, want 2", state.VerifiedDeliveries)
	}
}

func TestProveCompoundGoalRequiresEveryCriterion(t *testing.T) {
	_, source, owner, ts := proveGoalFixture(t, "compound criteria")
	first := provenEvidence(t, source, "第一条验收证据")
	second := provenEvidence(t, source, "第二条验收证据")
	goal, err := ts.addOneGoal(goalItem{Text: "复合目标", Kind: db.GoalKindBounded, Criteria: []db.GoalCriterion{
		{Text: "验收条目一"}, {Text: "验收条目二"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	state := readGoalState(t, owner, goal)
	if len(state.Criteria) != 2 || state.Criteria[0].ID != "c1" || state.Criteria[1].ID != "c2" {
		t.Fatalf("generated criteria ids = %+v", state.Criteria)
	}
	if out := proveGoalCriterion(t, ts, goal, first, ""); !strings.Contains(out, "criterion_id") {
		t.Fatalf("missing criterion_id accepted: %q", out)
	}
	if out := proveGoalCriterion(t, ts, goal, first, "c1"); !strings.Contains(out, "c2") {
		t.Fatalf("partial proof did not list missing criterion: %q", out)
	}
	if node, _ := owner.GetNode(goal); node == nil || node.State != "open" {
		t.Fatalf("goal met before all criteria were proven: %+v", node)
	}
	if out := proveGoalCriterion(t, ts, goal, second, "c1"); !strings.Contains(out, "重复绑定") {
		t.Fatalf("criterion rebound to another evidence: %q", out)
	}
	if out := proveGoalCriterion(t, ts, goal, first, "c2"); !strings.Contains(out, "不能重复用于其他条目") {
		t.Fatalf("same evidence reused across criteria: %q", out)
	}
	if out := proveGoalCriterion(t, ts, goal, second, "c2"); !strings.Contains(out, "marked met") {
		t.Fatalf("all criteria proven but goal not met: %q", out)
	}
	node, err := owner.GetNode(goal)
	if err != nil || node == nil || node.State != "met" {
		t.Fatalf("compound goal state=%+v err=%v, want met", node, err)
	}
	if state := readGoalState(t, owner, goal); state.CriterionProofs["c1"] != first || state.CriterionProofs["c2"] != second {
		t.Fatalf("criterion proofs = %v", state.CriterionProofs)
	}
}

func TestBoundedKindOverridesOpenEndedText(t *testing.T) {
	_, source, owner, ts := proveGoalFixture(t, "explicit bounded")
	evidence := provenEvidence(t, source, "已核验交付")
	goal, err := ts.addOneGoal(goalItem{Text: "尽可能多地收集目标信息", Kind: db.GoalKindBounded})
	if err != nil {
		t.Fatal(err)
	}
	if out := proveGoalCriterion(t, ts, goal, evidence, ""); !strings.Contains(out, "marked met") {
		t.Fatalf("explicit bounded goal not met: %q", out)
	}
	if node, _ := owner.GetNode(goal); node == nil || node.State != "met" {
		t.Fatalf("explicit bounded goal state=%+v", node)
	}
}

func TestGoalMetRejectsUnfinishedGoalsUnlessForced(t *testing.T) {
	_, _, owner, ts := proveGoalFixture(t, "goal met gate")
	human := NewToolSet(owner, "human")
	goal, err := owner.AddGoal(map[string]any{"text": "未完成目标"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	out := callWrite(t, ts.goalMet(), `{"reason":"test"}`).Flatten()
	if !strings.Contains(out, "拒绝结束任务") || !strings.Contains(out, fmt.Sprintf("#%d", goal)) {
		t.Fatalf("unfinished goal allowed: %q", out)
	}
	if ts.GoalMet || ts.ManualFinish {
		t.Fatalf("goal_met flags set without force")
	}
	out = callWrite(t, ts.goalMet(), `{"reason":"worker requested","force":true}`).Flatten()
	if !strings.Contains(out, "只允许人工对话发起") {
		t.Fatalf("non-human force accepted: %q", out)
	}
	out = callWrite(t, human.goalMet(), `{"reason":"operator requested","force":true}`).Flatten()
	if !strings.Contains(out, "with force") || !strings.Contains(out, fmt.Sprintf("#%d", goal)) {
		t.Fatalf("forced finish response = %q", out)
	}
	if !human.GoalMet || !human.ManualFinish {
		t.Fatalf("forced finish did not set terminal flags")
	}
	if node, _ := owner.GetNode(goal); node == nil || node.State != "open" {
		t.Fatalf("forced finish mutated goal state: %+v", node)
	}
}

func TestReportsEnvironmentTerminationKeepsTargetInvalidState(t *testing.T) {
	if ReportsEnvironmentTermination("http/1.1 409 invalid_state: target state conflict") {
		t.Fatal("target invalid_state was treated as platform termination")
	}
	if !ReportsEnvironmentTermination("平台返回 409 invalid_state") {
		t.Fatal("platform invalid_state was not treated as termination")
	}
	if !ReportsEnvironmentTermination("409 invalid_state: already finished") {
		t.Fatal("finished platform state was not treated as termination")
	}
}
