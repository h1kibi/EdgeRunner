package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestClassifyLastBlocker(t *testing.T) {
	tests := []struct {
		name       string
		activities []db.Activity
		attrs      map[string]int
		targets    []map[string]any
		want       string
	}{
		{name: "no blocker"},
		{name: "policy allow not configured", activities: []db.Activity{{Summary: "出站检查拒绝：allow_not_configured"}}, want: blockerPolicy},
		{name: "policy envelope not configured", activities: []db.Activity{{Detail: "envelope_not_configured"}}, want: blockerPolicy},
		{name: "policy authorized intranet range", activities: []db.Activity{{Summary: "目标不在预授权内网范围内"}}, want: blockerPolicy},
		{name: "channel proxy paused", activities: []db.Activity{{Summary: "paused_by_proxy"}}, want: blockerChannel},
		{name: "channel dead", activities: []db.Activity{{Summary: "通道故障"}}, want: blockerChannel},
		{name: "channel unhealthy", activities: []db.Activity{{Summary: "转发会话不健康，已拒绝请求"}}, want: blockerChannel},
		{name: "auth 429", activities: []db.Activity{{Summary: "HTTP 429 Too Many Requests"}}, want: blockerAuthRateLimit},
		{name: "auth rate limit", activities: []db.Activity{{Summary: "rate limit exceeded"}}, want: blockerAuthRateLimit},
		{name: "auth throttled", activities: []db.Activity{{Summary: "目标持续限流"}}, want: blockerAuthRateLimit},
		{name: "auth breaker", activities: []db.Activity{{Summary: "熔断生效"}}, want: blockerAuthRateLimit},
		{name: "auth attribution", attrs: map[string]int{"rate_limited": 2}, want: blockerAuthRateLimit},
		{name: "attack surface parked", targets: []map[string]any{{"state": db.TargetStateParked}}, want: blockerAttackSurfaceExhausted},
		{name: "attack surface exhausted", targets: []map[string]any{{"reason": "穷尽"}}, want: blockerAttackSurfaceExhausted},
		{name: "priority policy over channel", activities: []db.Activity{{Summary: "paused_by_proxy"}, {Summary: "allow_not_configured"}}, want: blockerPolicy},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyLastBlocker(tc.activities, tc.attrs, tc.targets); got != tc.want {
				t.Fatalf("classifyLastBlocker=%q want %q", got, tc.want)
			}
		})
	}
}

func TestPlannerOverviewAndWorkerContextExposeLastBlocker(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("last blocker", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	if _, err := store.AppendActivity(db.Activity{
		Kind: "tool_result", Tool: "http_request", Summary: "出站检查拒绝：allow_not_configured",
	}); err != nil {
		t.Fatal(err)
	}
	intentID, _, err := store.AddIntentWithEdges(map[string]any{"summary": "blocked by policy", "effort": "standard"}, 5, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	out := ts.plannerOverviewData()
	if got := out["last_blocker"]; got != blockerPolicy {
		t.Fatalf("planner overview last_blocker=%v want %q", got, blockerPolicy)
	}

	rendered := ts.renderWorkerTacticalContext(nodeByID(t, store, intentID))
	if !strings.Contains(rendered, "最近阻塞："+blockerPolicy) {
		t.Fatalf("worker tactical context missing last blocker line:\n%s", rendered)
	}
}
