package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestEmergencyStopBlocksEveryToolUntilCleared(t *testing.T) {
	g := New()
	stopped := true
	g.SetStopCheck(func() (bool, string) {
		if !stopped {
			return false, ""
		}
		return true, "操作者 EdgeRunner 紧急停止：疑似生产数据写入"
	})
	block := func(tool string, payload map[string]any) (bool, string) {
		t.Helper()
		input, _ := json.Marshal(payload)
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), tool, input)
		return blocked, message
	}
	for _, tc := range []struct {
		tool string
		in   map[string]any
	}{
		{"Bash", map[string]any{"command": "id"}},
		{"http_request", map[string]any{"method": "GET", "url": "https://app.example/x"}},
		{"graph_overview", map[string]any{}},
		{"list_assets", map[string]any{}},
	} {
		blocked, message := block(tc.tool, tc.in)
		if !blocked {
			t.Fatalf("%s was not blocked by the emergency stop", tc.tool)
		}
		if !strings.Contains(message, "紧急停止") || !strings.Contains(message, "疑似生产数据写入") {
			t.Fatalf("%s block message = %q", tc.tool, message)
		}
	}
	if audit := g.Audit(); len(audit) == 0 || audit[len(audit)-1].Action != "block" {
		t.Fatalf("emergency stop refusal was not audited: %+v", audit)
	}

	stopped = false
	if blocked, message := block("Bash", map[string]any{"command": "id"}); blocked {
		t.Fatalf("tool still blocked after clearing the latch: %s", message)
	}
}
