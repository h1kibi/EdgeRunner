package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func findingNode(payload map[string]any) *db.Node {
	raw, _ := json.Marshal(payload)
	return &db.Node{ID: 7, Kind: db.KindFinding, Payload: raw, CreatedAt: time.Unix(1700000000, 0)}
}

func reproductionSection(markdown string) string {
	const start = "**复现步骤：**"
	startIndex := strings.Index(markdown, start)
	if startIndex < 0 {
		return ""
	}
	rest := markdown[startIndex+len(start):]
	if end := strings.Index(rest, "**PoC / 证据：**"); end >= 0 {
		return rest[:end]
	}
	if end := strings.Index(rest, "### "); end >= 0 {
		return rest[:end]
	}
	return rest
}

func TestMarkdownRendersStructuredStepsInOrder(t *testing.T) {
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, "S3cr3tValue", "[REDACTED]")
	})
	t.Cleanup(func() { intercept.RegisterSecretRedactor(nil) })

	markdown := Markdown(Input{
		Title:       "reproduction",
		GeneratedAt: time.Unix(1700000000, 0),
		Findings: []*db.Node{findingNode(map[string]any{
			"vulnclass": "IDOR", "severity": "high", "summary": "越权读取订单",
			"evidence": map[string]any{"poc": "curl fixture"},
			"reproduction": map[string]any{
				"entry_point":   "GET /api/orders?user_id=2 (S3cr3tValue)",
				"prerequisites": []string{"已登录普通用户身份 A"},
				"steps": []map[string]any{
					{
						"request":       "GET /api/orders?user_id=1 HTTP/1.1",
						"response":      "HTTP/1.1 200 OK\n\n[{\"id\":1,\"owner\":\"A\"}]",
						"expected":      "返回当前用户自己的订单",
						"proves":        "正常对照",
						"evidence_refs": []string{"traffic:first"},
					},
					{
						"request":         "GET /api/orders?user_id=2 HTTP/1.1",
						"response":        "HTTP/1.1 200 OK\n\n[{\"id\":2,\"owner\":\"B\"}]",
						"expected":        "返回另一用户的订单",
						"proves":          "L3 越权读取",
						"evidence_refs":   []string{"traffic:second", "activity:9"},
						"traffic_id":      "second",
						"evidence_status": "unverified",
					},
				},
				"provenance": "由 report_finding 上报者提供",
			},
			// Unknown fields must not become report steps: only the structured
			// reproduction above is authoritative.
			"report": "额外测试步骤：DELETE /api/admin",
		})},
	})

	section := reproductionSection(markdown)
	if section == "" {
		t.Fatalf("missing reproduction section:\n%s", markdown)
	}
	if !strings.Contains(section, "GET /api/orders?user_id=2") || !strings.Contains(section, "已登录普通用户身份 A") {
		t.Fatalf("entry/prerequisites missing:\n%s", section)
	}
	first := strings.Index(section, `"owner":"A"`)
	second := strings.Index(section, `"owner":"B"`)
	if first < 0 || second < 0 || first > second {
		t.Fatalf("steps are not rendered in order:\n%s", section)
	}
	stepOne := section[:strings.Index(section, "**步骤 2**")]
	if strings.Contains(stepOne, `"owner":"B"`) {
		t.Fatalf("second response leaked into step 1:\n%s", stepOne)
	}
	if !strings.Contains(section, "`traffic:first`") || !strings.Contains(section, "`activity:9`") {
		t.Fatalf("evidence refs missing:\n%s", section)
	}
	if !strings.Contains(section, "`second`") || !strings.Contains(section, "未核验") {
		t.Fatalf("traffic id / unverified marker missing:\n%s", section)
	}
	if strings.Contains(markdown, "DELETE /api/admin") {
		t.Fatalf("AI-written steps leaked into the report:\n%s", markdown)
	}
	if strings.Contains(markdown, "S3cr3tValue") {
		t.Fatalf("secret leaked into the report:\n%s", markdown)
	}
}

func TestMarkdownMarksMissingReproductionIncomplete(t *testing.T) {
	markdown := Markdown(Input{
		Title:       "missing",
		GeneratedAt: time.Unix(1700000000, 0),
		Findings: []*db.Node{findingNode(map[string]any{
			"vulnclass": "RCE", "severity": "critical", "summary": "命令执行",
			"evidence": map[string]any{"poc": "id"},
		})},
	})
	if !strings.Contains(markdown, "复现步骤不完整。") {
		t.Fatalf("missing reproduction was not marked incomplete:\n%s", markdown)
	}
}

func TestMarkdownRendersCleanupInventory(t *testing.T) {
	summary := &db.TaskChannelSummary{Total: 3, CleanupRequired: 2, Closed: 1, Cleaned: 1, Active: 1}
	markdown := Markdown(Input{
		Title: "cleanup", GeneratedAt: time.Unix(1700000000, 0),
		CleanupSummary: summary,
		Cleanup: []db.TaskChannel{
			{Kind: "account", Name: "svc-backup", State: "cleaned", Owner: "operator-a", CleanupNote: "账号已删除"},
			{Kind: "bridge_file", Name: "upload.php", State: "closed", CleanupRequired: true, Owner: "operator-b",
				CleanupBlockedReason: "目标侧目录只读", CleanupNote: "删除上传文件"},
			{Kind: "process", Name: "socat-1", State: "active", CleanupRequired: true,
				CleanupNote: "停止进程 | 并确认无子进程"},
		},
	})
	if !strings.Contains(markdown, "## 清理与残留") {
		t.Fatalf("missing cleanup section:\n%s", markdown)
	}
	for _, want := range []string{
		"已确认清理：**1**", "待确认清理：**2**", "closed 不等于 cleaned",
		"upload.php", "operator-b", "目标侧目录只读", "socat-1", "未指定",
		"停止进程 \\| 并确认无子进程",
	} {
		if !strings.Contains(markdown, want) {
			t.Fatalf("cleanup report missing %q:\n%s", want, markdown)
		}
	}
	if strings.Contains(markdown, "| account | svc-backup |") {
		t.Fatalf("cleaned resource listed as pending:\n%s", markdown)
	}
}

func TestMarkdownTableCellEscapesPipesAndLineBreaks(t *testing.T) {
	got := mdCell("  a|b\r\nc\rd  ")
	const want = `a\|b  c d`
	if got != want {
		t.Fatalf("mdCell = %q, want %q", got, want)
	}
}

func TestMarkdownCleanupEmptyAndFailureAreDistinct(t *testing.T) {
	empty := Markdown(Input{Title: "empty", GeneratedAt: time.Unix(1700000000, 0)})
	if !strings.Contains(empty, "未登记目标侧资源") {
		t.Fatalf("empty cleanup report = %s", empty)
	}
	failed := Markdown(Input{Title: "failed", GeneratedAt: time.Unix(1700000000, 0), CleanupError: "db down"})
	if !strings.Contains(failed, "清理台账读取失败") || !strings.Contains(failed, "不能据此认为没有残留") {
		t.Fatalf("failed cleanup report = %s", failed)
	}
}
