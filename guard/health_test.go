package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func gatedCall(t *testing.T, g *Guard, tool string, payload map[string]any) (bool, string) {
	t.Helper()
	input, _ := json.Marshal(payload)
	blocked, message, _ := g.Hooks().PreToolUse(context.Background(), tool, input)
	return blocked, message
}

func TestBusinessHealthGatesOnlyHighImpactActions(t *testing.T) {
	g := New()
	g.SetBusinessHealthCheck(func() (bool, string) {
		return true, "1 个业务健康信号待复核"
	})

	for _, call := range []struct {
		tool    string
		payload map[string]any
	}{
		{"http_request", map[string]any{"method": "POST", "url": "https://shop.example/orders"}},
		{"http_request", map[string]any{"method": "DELETE", "url": "https://shop.example/orders/1"}},
		{"nuclei", map[string]any{"target": "https://shop.example"}},
	} {
		blocked, message := gatedCall(t, g, call.tool, call.payload)
		if !blocked {
			t.Fatalf("%s %v was not blocked", call.tool, call.payload)
		}
		for _, want := range []string{"业务健康存在未复核异常", "1 个业务健康信号待复核", "business_health action=check"} {
			if !strings.Contains(message, want) {
				t.Fatalf("%s block message %q missing %q", call.tool, message, want)
			}
		}
	}

	// Reads, review, bookkeeping, authentication, pivot and scripts are not
	// paused by a health signal; their effect on the business surface is either
	// none or cannot be classified here.
	for _, call := range []struct {
		tool    string
		payload map[string]any
	}{
		{"http_request", map[string]any{"method": "GET", "url": "https://shop.example/"}},
		{"http_request", map[string]any{"method": "HEAD", "url": "https://shop.example/"}},
		{"business_health", map[string]any{"action": "check", "url": "https://shop.example/health"}},
		{"record_fact", map[string]any{"summary": "observed"}},
		{"credential_verify", map[string]any{"credential_id": 1, "target": "10.0.0.5"}},
		{"listener_start", map[string]any{"port": 9001}},
		{"Bash", map[string]any{"command": "id"}},
	} {
		if blocked, message := gatedCall(t, g, call.tool, call.payload); blocked {
			t.Fatalf("%s %v was blocked by business health: %s", call.tool, call.payload, message)
		}
	}

	clear := New()
	clear.SetBusinessHealthCheck(func() (bool, string) { return false, "" })
	if blocked, message := gatedCall(t, clear, "http_request", map[string]any{"method": "POST", "url": "https://shop.example/orders"}); blocked {
		t.Fatalf("healthy ledger changed existing behavior: %s", message)
	}
	unwired := New()
	if blocked, message := gatedCall(t, unwired, "http_request", map[string]any{"method": "POST", "url": "https://shop.example/orders"}); blocked {
		t.Fatalf("guard without a health check blocked a call: %s", message)
	}
}

func TestBusinessHealthRecheckedAfterApprovalWait(t *testing.T) {
	ic := newStubInterceptor(t)
	g := newGuard(ic)
	g.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite},
		ApprovalRequired: []string{db.ProgramActionWrite},
	})
	anomalous := false
	g.SetBusinessHealthCheck(func() (bool, string) {
		if !anomalous {
			return false, ""
		}
		return true, "1 个业务健康信号待复核"
	})
	ic.onAsk = func() { anomalous = true }

	input, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://shop.example/orders"})
	blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "http_request", input)
	if !blocked || !strings.Contains(message, "审批等待期间授权策略已变更") ||
		!strings.Contains(message, "业务健康存在未复核异常") {
		t.Fatalf("anomaly observed during approval was not re-checked: blocked=%v message=%q", blocked, message)
	}
}
