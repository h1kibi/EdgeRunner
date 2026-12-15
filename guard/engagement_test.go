package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestUnclassifiedToolUsesResolverUnderRestrictedProfile(t *testing.T) {
	g := New()
	g.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
	g.SetToolActionResolver(func(tool string) (string, bool) {
		if tool == "host_tool" {
			return db.ProgramActionWrite, true
		}
		return "", false
	})
	blocked, message, err := g.Hooks().PreToolUse(context.Background(), "host_tool", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if !blocked || !strings.Contains(message, "allowed_actions") {
		t.Fatalf("unclassified host tool bypassed the allowlist: blocked=%v message=%q", blocked, message)
	}
}

func TestEngagementReadOnlyBlocksStateChangingTools(t *testing.T) {
	g := New()
	g.SetEngagementPolicy(true, "真实任务缺少 company/scope/授权边界，已进入只读模式")
	block := func(tool string, payload map[string]any) (bool, string) {
		t.Helper()
		input, _ := json.Marshal(payload)
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), tool, input)
		return blocked, message
	}

	blockedTools := []string{
		"Bash", "shell_open", "shell_send", "shell_close", "python_exec",
		"ssh_exec", "db_inspect", "tcp_send", "credential_verify",
		"pivot_open", "pivot_bridge", "listener_start", "listener_send", "listener_stop", "nuclei",
	}
	for _, tool := range blockedTools {
		blocked, message := block(tool, map[string]any{"command": "id"})
		if !blocked {
			t.Fatalf("%s was not blocked under read-only policy", tool)
		}
		if !strings.Contains(message, "ARTEX 平台管控·非目标防御") ||
			!strings.Contains(message, "真实任务缺少 company/scope/授权边界") {
			t.Fatalf("%s block message = %q", tool, message)
		}
	}

	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "TRACE"} {
		blocked, message := block("http_request", map[string]any{"method": method, "url": "https://app.example/x"})
		if !blocked || !strings.Contains(message, "仅允许 GET/HEAD/OPTIONS") {
			t.Fatalf("http_request %s blocked=%v message=%q", method, blocked, message)
		}
	}
	for _, method := range []string{"", "GET", "get", "HEAD", "OPTIONS"} {
		if blocked, message := block("http_request", map[string]any{"method": method, "url": "https://app.example/x"}); blocked {
			t.Fatalf("http_request %q blocked: %s", method, message)
		}
	}

	for _, tool := range []string{
		"WebFetch", "net_probe", "ffuf", "wafw00f", "credential_list",
		"list_assets", "list_coverage", "list_capabilities", "graph_overview", "record_coverage",
		"lease_status", "wait_for_lease",
	} {
		if blocked, message := block(tool, map[string]any{"url": "https://app.example/x"}); blocked {
			t.Fatalf("%s should stay available under read-only policy: %s", tool, message)
		}
	}
}

func TestEngagementBenchmarkKeepsExistingBehavior(t *testing.T) {
	g := New()
	g.SetEngagementPolicy(false, "")
	input, _ := json.Marshal(map[string]any{"command": "id"})
	if blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input); blocked {
		t.Fatalf("benchmark Bash blocked: %s", message)
	}
	post, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://app.example/x"})
	if blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "http_request", post); blocked {
		t.Fatalf("benchmark POST blocked: %s", message)
	}
}

func TestProgramActionPolicyBlocksAndApproves(t *testing.T) {
	g := New()
	g.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
	block := func(tool string, payload map[string]any) (bool, string) {
		t.Helper()
		input, _ := json.Marshal(payload)
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), tool, input)
		return blocked, message
	}
	if blocked, _ := block("http_request", map[string]any{"method": "GET", "url": "https://app.example/"}); blocked {
		t.Fatal("GET was blocked by a read-only action allowlist")
	}
	if blocked, message := block("http_request", map[string]any{"method": "POST", "url": "https://app.example/"}); !blocked ||
		!strings.Contains(message, "write") {
		t.Fatalf("POST block = %v %q", blocked, message)
	}
	if blocked, _ := block("Bash", map[string]any{"command": "id"}); !blocked {
		t.Fatal("Bash was allowed by an allowlist without script")
	}
	if blocked, message := block("lease_status", map[string]any{"host": "app.example"}); blocked {
		t.Fatalf("lease_status blocked by read-only action allowlist: %s", message)
	}
	if blocked, message := block("wait_for_lease", map[string]any{"host": "app.example"}); blocked {
		t.Fatalf("wait_for_lease blocked by read-only action allowlist: %s", message)
	}

	approval := New()
	approval.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite},
		ApprovalRequired: []string{db.ProgramActionWrite},
	})
	input, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://app.example/"})
	blocked, message, _ := approval.Hooks().PreToolUse(context.Background(), "http_request", input)
	if !blocked || !strings.Contains(message, "未配置审批通道") {
		t.Fatalf("approval without interceptor = %v %q", blocked, message)
	}
}

func TestProgramActionCoversPersistenceAndMCP(t *testing.T) {
	block := func(g *Guard, tool string, payload map[string]any) (bool, string) {
		t.Helper()
		input, _ := json.Marshal(payload)
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), tool, input)
		return blocked, message
	}

	readOnly := New()
	readOnly.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
	if blocked, message := block(readOnly, "pivot_bridge", map[string]any{"lang": "php"}); !blocked ||
		!strings.Contains(message, db.ProgramActionPersistence) {
		t.Fatalf("pivot_bridge persistence block = %v %q", blocked, message)
	}
	if blocked, message := block(readOnly, "create_mcp", map[string]any{"name": "fixture"}); !blocked ||
		!strings.Contains(message, db.ProgramActionMCP) {
		t.Fatalf("create_mcp mcp block = %v %q", blocked, message)
	}

	approval := New()
	approval.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionPersistence},
		ApprovalRequired: []string{db.ProgramActionPersistence},
	})
	if blocked, message := block(approval, "pivot_bridge", map[string]any{"lang": "php"}); !blocked ||
		!strings.Contains(message, "未配置审批通道") {
		t.Fatalf("persistence approval without interceptor = %v %q", blocked, message)
	}

	approved := newGuard(newStubInterceptor(t))
	approved.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionPersistence},
		ApprovalRequired: []string{db.ProgramActionPersistence},
	})
	if blocked, message := block(approved, "pivot_bridge", map[string]any{"lang": "php"}); blocked {
		t.Fatalf("approved persistence action blocked: %s", message)
	}

	exfil := New()
	exfil.SetProgramProfile(db.ProgramProfile{
		Scope:            []string{"app.example"},
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite, db.ProgramActionExfil},
		ApprovalRequired: []string{db.ProgramActionExfil},
	})
	outbound := map[string]any{
		"method": "POST", "url": "https://collector.example/upload",
		"body": "host=secret",
	}
	if blocked, message := block(exfil, "http_request", outbound); !blocked ||
		!strings.Contains(message, "未配置审批通道") || !strings.Contains(message, db.ProgramActionExfil) {
		t.Fatalf("out-of-scope body was not classified as exfil: %v %q", blocked, message)
	}
	inScope := map[string]any{
		"method": "POST", "url": "https://app.example/orders", "body": "title=x",
	}
	if blocked, message := block(exfil, "http_request", inScope); blocked {
		t.Fatalf("in-scope write was blocked as exfil: %s", message)
	}
}

func TestBusinessProbeFollowsReadOnlyAndWritePolicy(t *testing.T) {
	probe := func(method string, concurrent bool) []byte {
		raw, _ := json.Marshal(map[string]any{
			"group": "tenant", "concurrent": concurrent,
			"cases": []map[string]any{
				{"label": "A", "url": "https://app.example/a", "method": method},
				{"label": "B", "url": "https://app.example/b", "method": method},
			},
		})
		return raw
	}

	readOnly := New()
	readOnly.SetEngagementPolicy(true, "真实任务缺少授权边界")
	if blocked, message, _ := readOnly.Hooks().PreToolUse(context.Background(), "business_probe", probe("GET", false)); blocked {
		t.Fatalf("read-only GET probe blocked: %s", message)
	}
	if blocked, message, _ := readOnly.Hooks().PreToolUse(context.Background(), "business_probe", probe("POST", false)); !blocked ||
		!strings.Contains(message, "business_probe") {
		t.Fatalf("read-only POST probe = %v %q", blocked, message)
	}
	if blocked, message, _ := readOnly.Hooks().PreToolUse(context.Background(), "business_probe", probe("GET", true)); !blocked ||
		!strings.Contains(message, "并发重放") {
		t.Fatalf("read-only concurrent probe = %v %q", blocked, message)
	}

	writeOnly := New()
	writeOnly.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
	if blocked, message, _ := writeOnly.Hooks().PreToolUse(context.Background(), "business_probe", probe("GET", false)); blocked {
		t.Fatalf("read action allowlist blocked a GET probe: %s", message)
	}
	if blocked, message, _ := writeOnly.Hooks().PreToolUse(context.Background(), "business_probe", probe("PUT", false)); !blocked ||
		!strings.Contains(message, "write") {
		t.Fatalf("write probe bypassed the action allowlist: %v %q", blocked, message)
	}

	approval := New()
	approval.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite},
		ApprovalRequired: []string{db.ProgramActionWrite},
	})
	if blocked, message, _ := approval.Hooks().PreToolUse(context.Background(), "business_probe", probe("POST", false)); !blocked ||
		!strings.Contains(message, "未配置审批通道") {
		t.Fatalf("write probe bypassed approval: %v %q", blocked, message)
	}

	approved := newGuard(newStubInterceptor(t))
	approved.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite},
		ApprovalRequired: []string{db.ProgramActionWrite},
	})
	if blocked, message, _ := approved.Hooks().PreToolUse(context.Background(), "business_probe", probe("POST", false)); blocked {
		t.Fatalf("approved write probe blocked: %s", message)
	}

	dryRun := New()
	dryRun.SetProgramProfile(db.ProgramProfile{DryRun: true})
	readInput, _ := json.Marshal(map[string]any{"method": "GET", "url": "https://app.example/"})
	if blocked, message, _ := dryRun.Hooks().PreToolUse(context.Background(), "http_request", readInput); blocked {
		t.Fatalf("dry_run blocked a read request: %s", message)
	}
	writeInput, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://app.example/", "body": "x"})
	if blocked, message, _ := dryRun.Hooks().PreToolUse(context.Background(), "http_request", writeInput); !blocked ||
		!strings.Contains(message, "dry_run 只允许只读动作") {
		t.Fatalf("dry_run allowed a write: %v %q", blocked, message)
	}
	if blocked, message, _ := dryRun.Hooks().PreToolUse(context.Background(), "pivot_open",
		json.RawMessage(`{"name":"x","mode":"ssh"}`)); !blocked || !strings.Contains(message, "dry_run") {
		t.Fatalf("dry_run allowed a pivot: %v %q", blocked, message)
	}
	if blocked, message, _ := dryRun.Hooks().PreToolUse(context.Background(), "record_fact",
		json.RawMessage(`{"summary":"local ledger write"}`)); blocked {
		t.Fatalf("dry_run blocked a local bookkeeping tool: %s", message)
	}
	if blocked, message, _ := dryRun.Hooks().PreToolUse(context.Background(), "listener_stop",
		json.RawMessage(`{"name":"cleanup"}`)); blocked {
		t.Fatalf("dry_run blocked deliberate cleanup: %s", message)
	}
}

func TestApprovalWaitRechecksLivePolicy(t *testing.T) {
	t.Run("program profile narrowed", func(t *testing.T) {
		ic := newStubInterceptor(t)
		g := newGuard(ic)
		g.SetProgramProfile(db.ProgramProfile{
			AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite},
			ApprovalRequired: []string{db.ProgramActionWrite},
		})
		ic.onAsk = func() {
			g.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
		}
		input, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://app.example/orders"})
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "http_request", input)
		if !blocked || !strings.Contains(message, "审批等待期间授权策略已变更") {
			t.Fatalf("narrowed profile was not re-checked: blocked=%v message=%q", blocked, message)
		}
	})

	t.Run("read-only activated", func(t *testing.T) {
		ic := newStubInterceptor(t)
		g := newGuard(ic)
		g.SetProgramProfile(db.ProgramProfile{
			AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite},
			ApprovalRequired: []string{db.ProgramActionWrite},
		})
		ic.onAsk = func() { g.SetEngagementPolicy(true, "授权边界被撤销") }
		input, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://app.example/orders"})
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "http_request", input)
		if !blocked || !strings.Contains(message, "审批等待期间授权策略已变更") ||
			!strings.Contains(message, "只读") {
			t.Fatalf("read-only change was not re-checked: blocked=%v message=%q", blocked, message)
		}
	})

	t.Run("approval requirement added during rule wait", func(t *testing.T) {
		ic := newStubInterceptor(t)
		g := newGuard(ic)
		g.SetProgramProfile(db.ProgramProfile{
			AllowedActions: []string{db.ProgramActionRead, db.ProgramActionWrite, db.ProgramActionScript},
		})
		ic.setRules([]db.InterceptRule{{
			ID: 1, Enabled: true, Action: "ask", Pattern: "id", Message: "需要人工确认",
		}})
		ic.onAsk = func() {
			g.SetProgramProfile(db.ProgramProfile{
				AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionWrite, db.ProgramActionScript},
				ApprovalRequired: []string{db.ProgramActionScript},
			})
		}
		input, _ := json.Marshal(map[string]any{"command": "id"})
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input)
		if !blocked || !strings.Contains(message, "新增了人工审批要求") {
			t.Fatalf("new approval requirement was bypassed: blocked=%v message=%q", blocked, message)
		}
	})

	t.Run("asset block rule added during rule approval wait", func(t *testing.T) {
		ic := newStubInterceptor(t)
		g := newGuard(ic)
		g.SetProgramProfile(db.ProgramProfile{
			AllowedActions: []string{db.ProgramActionRead, db.ProgramActionWrite, db.ProgramActionScript},
		})
		var rules []db.AssetInterceptRule
		g.SetAssetIntercept(func() (block, allow []db.AssetInterceptRule, err error) {
			return rules, nil, nil
		})
		ic.setRules([]db.InterceptRule{{
			ID: 1, Enabled: true, Action: "ask", Pattern: "curl", Message: "需要人工确认",
		}})
		ic.onAsk = func() {
			rules = []db.AssetInterceptRule{{
				ID: 2, Enabled: true, Kind: "fuzzy_domain", Pattern: "app.example",
			}}
		}
		input, _ := json.Marshal(map[string]any{"command": "curl https://app.example/orders"})
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input)
		if !blocked || !strings.Contains(message, "审批等待期间授权策略已变更") ||
			!strings.Contains(message, "命中资产拦截规则") {
			t.Fatalf("asset rule added during approval was not re-checked: blocked=%v message=%q", blocked, message)
		}
	})

	t.Run("rule approval after policy change", func(t *testing.T) {
		ic := newStubInterceptor(t)
		g := newGuard(ic)
		g.SetProgramProfile(db.ProgramProfile{
			AllowedActions: []string{db.ProgramActionRead, db.ProgramActionWrite, db.ProgramActionScript},
		})
		ic.setRules([]db.InterceptRule{{
			ID: 1, Enabled: true, Action: "ask", Pattern: "id", Message: "需要人工确认",
		}})
		ic.onAsk = func() {
			g.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
		}
		input, _ := json.Marshal(map[string]any{"command": "id"})
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input)
		if !blocked || !strings.Contains(message, "审批等待期间授权策略已变更") {
			t.Fatalf("rule approval survived a policy change: blocked=%v message=%q", blocked, message)
		}
	})
}

func TestSensitiveTargetsRequireApproval(t *testing.T) {
	profile := db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionScript, db.ProgramActionIntrusive},
		SensitiveTargets: []string{"admin.example.com", "10.20.2.0/24"},
	}
	g := New()
	g.SetProgramProfile(profile)
	call := func(tool string, payload map[string]any) (bool, string) {
		t.Helper()
		input, _ := json.Marshal(payload)
		blocked, message, _ := g.Hooks().PreToolUse(context.Background(), tool, input)
		return blocked, message
	}
	if blocked, message := call("http_request", map[string]any{"method": "GET", "url": "https://admin.example.com/"}); !blocked ||
		!strings.Contains(message, "sensitive_targets") {
		t.Fatalf("sensitive GET blocked=%v message=%q", blocked, message)
	}
	if blocked, message := call("http_request", map[string]any{"method": "GET", "url": "https://app.example.com/"}); blocked {
		t.Fatalf("non-sensitive GET blocked: %s", message)
	}
	if blocked, message := call("net_probe", map[string]any{"targets": []string{"10.20.2.7"}}); !blocked ||
		!strings.Contains(message, "sensitive_targets") {
		t.Fatalf("sensitive probe blocked=%v message=%q", blocked, message)
	}
	if blocked, message := call("Bash", map[string]any{"command": "curl https://app.example.com/"}); !blocked ||
		!strings.Contains(message, "sensitive_targets") {
		t.Fatalf("unclassifiable script blocked=%v message=%q", blocked, message)
	}

	approved := newGuard(newStubInterceptor(t))
	approved.SetProgramProfile(profile)
	input, _ := json.Marshal(map[string]any{"method": "GET", "url": "https://admin.example.com/"})
	if blocked, message, _ := approved.Hooks().PreToolUse(context.Background(), "http_request", input); blocked {
		t.Fatalf("sensitive target was not approved: %s", message)
	}
}

func TestConfirmIntentDependencyRequiresOperatorApproval(t *testing.T) {
	ic := newStubInterceptor(t)
	asked := false
	ic.onAsk = func() { asked = true }
	g := newGuard(ic)
	blocked, message, err := g.Hooks().PreToolUse(context.Background(), "confirm_intent_dependency",
		json.RawMessage(`{"intent_id":1,"group_id":"mfa"}`))
	if err != nil {
		t.Fatal(err)
	}
	if blocked || !asked {
		t.Fatalf("operator approval not requested: blocked=%v asked=%v message=%q", blocked, asked, message)
	}

	noChannel := New()
	blocked, message, err = noChannel.Hooks().PreToolUse(context.Background(), "confirm_intent_dependency",
		json.RawMessage(`{"intent_id":1,"group_id":"mfa"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !blocked || !strings.Contains(message, "审批通道") {
		t.Fatalf("missing approval channel did not fail closed: blocked=%v message=%q", blocked, message)
	}
}

func TestReadOnlyRejectsUnclassifiedDelayedTool(t *testing.T) {
	g := New()
	g.SetEngagementPolicy(true, "只读任务")
	blocked, message, err := g.Hooks().PreToolUse(context.Background(), "ExecuteExtraTool",
		json.RawMessage(`{"tool_name":"mcp__unknown__write","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !blocked || !strings.Contains(message, "只读") {
		t.Fatalf("unclassified delayed tool was not rejected: blocked=%v message=%q", blocked, message)
	}
}

func TestPlatformSkillWritesAreRestrictedActions(t *testing.T) {
	g := New()
	g.SetProgramProfile(db.ProgramProfile{AllowedActions: []string{db.ProgramActionRead}})
	for _, tool := range []string{"create_skill", "update_skill_file"} {
		blocked, message, err := g.Hooks().PreToolUse(context.Background(), tool,
			json.RawMessage(`{"name":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		if !blocked || !strings.Contains(message, "allowed_actions") {
			t.Fatalf("%s bypassed the action allowlist: blocked=%v message=%q", tool, blocked, message)
		}
	}
}

func TestConfirmIntentDependencyDenyRuleSkipsApprovalWait(t *testing.T) {
	ic := newStubInterceptor(t)
	ic.setTools([]string{"Bash", "WebFetch", "ExecuteExtraTool", "confirm_intent_dependency"})
	ic.setRules([]db.InterceptRule{{ID: 1, Enabled: true, Pattern: `"group_id":"mfa"`, Action: "deny", Message: "规则拒绝"}})
	asked := false
	ic.onAsk = func() { asked = true }
	g := newGuard(ic)
	blocked, message, err := g.Hooks().PreToolUse(context.Background(), "confirm_intent_dependency",
		json.RawMessage(`{"intent_id":1,"group_id":"mfa"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !blocked || asked || !strings.Contains(message, "规则拒绝") {
		t.Fatalf("deny rule did not preempt approval: blocked=%v asked=%v message=%q", blocked, asked, message)
	}
}
