package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestMarkdownGroupsFindingsByTriageState(t *testing.T) {
	markdown := Markdown(Input{
		Title:       "grouping",
		GeneratedAt: time.Unix(1700000000, 0),
		Findings: []*db.Node{
			findingNode(map[string]any{"name": "confirmed", "severity": "high", "triage_state": "confirmed"}),
			findingNode(map[string]any{"name": "review", "severity": "medium", "triage_state": "verifying"}),
			findingNode(map[string]any{"name": "missing-verdict"}),
			findingNode(map[string]any{"name": "excluded", "severity": "low", "triage_state": "rejected"}),
		},
	})
	for _, want := range []string{
		"确认发现：**1** 个",
		"待复核（未确认）：**2** 个",
		"已排除：**1** 个",
		"### 已确认发现",
		"### 待复核发现（未确认）",
		"### 已排除发现",
	} {
		if !strings.Contains(markdown, want) {
			t.Fatalf("report missing %q:\n%s", want, markdown)
		}
	}
	confirmed := strings.Index(markdown, "### 已确认发现")
	review := strings.Index(markdown, "### 待复核发现（未确认）")
	excluded := strings.Index(markdown, "### 已排除发现")
	if confirmed < 0 || review < 0 || excluded < 0 || !(confirmed < review && review < excluded) {
		t.Fatalf("group order is wrong: %d %d %d\n%s", confirmed, review, excluded, markdown)
	}
}

func TestMarkdownQuoteReadFailureIsNotAnEmptyQuoteSet(t *testing.T) {
	failed := Markdown(Input{
		Title:               "read failure",
		GeneratedAt:         time.Unix(1700000000, 0),
		Findings:            []*db.Node{findingNode(map[string]any{"name": "finding"})},
		EvidenceQuotesError: "db down",
	})
	if !strings.Contains(failed, "引用核验读取失败") || !strings.Contains(failed, "不能据此认为没有引用") {
		t.Fatalf("read failure was not distinguished:\n%s", failed)
	}

	empty := Markdown(Input{
		Title:       "empty",
		GeneratedAt: time.Unix(1700000000, 0),
		Findings:    []*db.Node{findingNode(map[string]any{"name": "finding"})},
	})
	if !strings.Contains(empty, "没有引用核验记录") || strings.Contains(empty, "读取失败") {
		t.Fatalf("empty quote set was not rendered as empty:\n%s", empty)
	}
}
