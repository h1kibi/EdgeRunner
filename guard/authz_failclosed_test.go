package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRestrictedProfileRejectsUnclassifiedTool(t *testing.T) {
	profiles := []struct {
		name    string
		profile db.ProgramProfile
	}{
		{"allowlist", db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}}},
		{"approval", db.ProgramProfile{ApprovalRequired: []string{db.ProgramActionScript}}},
		{"sensitive", db.ProgramProfile{SensitiveTargets: []string{"admin.example.com"}}},
	}
	for _, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			g := New()
			g.SetProgramProfile(tc.profile)
			blocked, message, err := g.Hooks().PreToolUse(context.Background(), "unclassified_system_tool",
				json.RawMessage(`{"query":"x"}`))
			if err != nil {
				t.Fatal(err)
			}
			if !blocked || !strings.Contains(message, "受限策略下无法分类的工具被拒绝") {
				t.Fatalf("unclassified tool under a restricted profile: blocked=%v message=%q", blocked, message)
			}
		})
	}
}

func TestOpenProfileAllowsUnclassifiedTool(t *testing.T) {
	g := New()
	g.SetProgramProfile(db.ProgramProfile{})
	if blocked, message, err := g.Hooks().PreToolUse(context.Background(), "unclassified_system_tool",
		json.RawMessage(`{"query":"x"}`)); err != nil || blocked {
		t.Fatalf("profile with no restrictions blocked an unclassified tool: blocked=%v message=%q err=%v", blocked, message, err)
	}
}

func TestRestrictedProfileKeepsLocalBookkeeping(t *testing.T) {
	g := New()
	g.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
	for _, tool := range []string{"record_fact", "list_coverage"} {
		if blocked, message, err := g.Hooks().PreToolUse(context.Background(), tool,
			json.RawMessage(`{"summary":"local ledger write"}`)); err != nil || blocked {
			t.Fatalf("%s blocked by a restricted profile: blocked=%v message=%q err=%v", tool, blocked, message, err)
		}
	}
}

func TestReadOnlyRejectsUnclassifiedToolWithoutResolver(t *testing.T) {
	g := New()
	g.SetEngagementPolicy(true, "只读任务")
	for _, tool := range []string{"custom_unclassified_tool", "mcp__vendor__write"} {
		blocked, message, err := g.Hooks().PreToolUse(context.Background(), tool, json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if !blocked || !strings.Contains(message, "只读模式下无法分类的工具被拒绝") {
			t.Fatalf("%s under read-only: blocked=%v message=%q", tool, blocked, message)
		}
	}
}

func TestReadOnlyRejectsMCPPrefixEvenWhenResolverCallsItRead(t *testing.T) {
	g := New()
	g.SetEngagementPolicy(true, "只读任务")
	g.SetToolActionResolver(func(string) (string, bool) { return db.ProgramActionRead, true })
	blocked, message, err := g.Hooks().PreToolUse(context.Background(), "mcp__vendor__list",
		json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if !blocked || !strings.Contains(message, "无法分类的工具被拒绝") {
		t.Fatalf("mcp prefix was not refused: blocked=%v message=%q", blocked, message)
	}
}

func TestReadOnlyResolverAnswerControlsCustomTool(t *testing.T) {
	readOnly := New()
	readOnly.SetEngagementPolicy(true, "只读任务")
	readOnly.SetToolActionResolver(func(tool string) (string, bool) {
		switch tool {
		case "custom_read":
			return db.ProgramActionRead, true
		case "custom_write":
			return db.ProgramActionWrite, true
		}
		return "", false
	})
	if blocked, message, _ := readOnly.Hooks().PreToolUse(context.Background(), "custom_read",
		json.RawMessage(`{}`)); blocked {
		t.Fatalf("positively read-classified tool blocked: %s", message)
	}
	if blocked, message, _ := readOnly.Hooks().PreToolUse(context.Background(), "custom_write",
		json.RawMessage(`{}`)); !blocked {
		t.Fatalf("write-classified tool allowed in read-only mode: %s", message)
	}

	unclassified := New()
	unclassified.SetEngagementPolicy(true, "只读任务")
	unclassified.SetToolActionResolver(func(string) (string, bool) { return "", false })
	blocked, message, _ := unclassified.Hooks().PreToolUse(context.Background(), "custom_unclassified",
		json.RawMessage(`{}`))
	if !blocked || !strings.Contains(message, "只读模式下无法分类的工具被拒绝") {
		t.Fatalf("resolver ok=false was treated as read-only: blocked=%v message=%q", blocked, message)
	}
}

func TestReadOnlyKeepsRegisteredReadTools(t *testing.T) {
	g := New()
	g.SetEngagementPolicy(true, "只读任务")
	for _, tool := range []string{"net_probe", "ffuf", "web_recon", "record_fact", "list_coverage", "graph_overview"} {
		if blocked, message, _ := g.Hooks().PreToolUse(context.Background(), tool,
			json.RawMessage(`{"target":"https://app.example/"}`)); blocked {
			t.Fatalf("registered read/bookkeeping tool %s blocked: %s", tool, message)
		}
	}
}

func TestReadOnlyRejectsUnclassifiedDelayedPlainTool(t *testing.T) {
	g := New()
	g.SetEngagementPolicy(true, "只读任务")
	blocked, message, err := g.Hooks().PreToolUse(context.Background(), "ExecuteExtraTool",
		json.RawMessage(`{"tool_name":"custom_unclassified","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !blocked || !strings.Contains(message, "只读模式下无法分类的工具被拒绝") {
		t.Fatalf("unclassified delayed tool: blocked=%v message=%q", blocked, message)
	}
}
