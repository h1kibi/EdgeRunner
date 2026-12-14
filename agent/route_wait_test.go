package agent

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestIntentRouteWaitSeparatesHumanRetryAndReady(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cases := []struct {
		name  string
		state string
		body  string
		want  string
	}{
		{"running", "running", `{}`, RouteWaitActive},
		{"paused", "paused", `{"paused_reason":"等待操作者确认"}`, RouteWaitHumanReview},
		{"retry in future", "open", `{"retry_unix":1700000060}`, RouteWaitRetry},
		{"retry elapsed", "open", `{"retry_unix":1699999990}`, RouteWaitReady},
		{"terminal", "done", `{}`, RouteWaitFinished},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			wait := intentRouteWait(&db.Node{State: test.state, Payload: json.RawMessage(test.body)}, now)
			if wait.State != test.want {
				t.Fatalf("state=%q want %q (%+v)", wait.State, test.want, wait)
			}
		})
	}
}

func TestBetterWaitKeepsHumanAheadOfRetryAndBudget(t *testing.T) {
	current := routeWait{State: RouteWaitReady, Priority: routeWaitPriorityReady}
	next := betterWait(current, routeWait{State: RouteWaitRetry, Priority: routeWaitPriorityRetry})
	if next.State != RouteWaitRetry {
		t.Fatalf("retry did not outrank ready: %+v", next)
	}
	next = betterWait(next, routeWait{State: RouteWaitHumanReview, Priority: routeWaitPriorityHuman})
	if next.State != RouteWaitHumanReview {
		t.Fatalf("human review did not outrank retry: %+v", next)
	}
	next = betterWait(next, routeWait{State: RouteWaitBudget, Priority: routeWaitPriorityBudget})
	if next.State != RouteWaitHumanReview {
		t.Fatalf("budget must not replace a human wait: %+v", next)
	}
}

func TestRouteBudgetRemainingOmitsUnlimitedDimensions(t *testing.T) {
	remaining := routeBudgetRemaining(
		db.RouteBudget{MaxToolCalls: 10, MaxWallSeconds: 60},
		db.RouteBudgetUsed{ToolCalls: 12, WallMS: 30_000},
	)
	if remaining["tool_calls"]["remaining"] != 0 || remaining["tool_calls"]["used"] != 12 {
		t.Fatalf("tool call remaining = %+v", remaining["tool_calls"])
	}
	if remaining["wall_seconds"]["remaining"] != 30 {
		t.Fatalf("wall remaining = %+v", remaining["wall_seconds"])
	}
	if _, ok := remaining["input_tokens"]; ok {
		t.Fatalf("unlimited dimension leaked into projection: %+v", remaining)
	}
	if routeBudgetRemaining(db.RouteBudget{}, db.RouteBudgetUsed{ToolCalls: 1}) != nil {
		t.Fatal("empty budget produced a remaining block")
	}
}
