// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// GoalStatus is the goal completion state reported by the API:
	// not_applicable / met / partial / unmet.
	GoalStatus string
	// FinishReason is the actual end reason: completed / timeout /
	// budget_exhausted / user_stopped / manual_finish / failed, empty when unknown.
	FinishReason string
	// EvidenceQuotes maps a finding node id to the quote checks saved with its
	// report. A finding with no entry is rendered as "未提供引用核验".
	EvidenceQuotes map[int64][]db.FindingEvidenceQuote
}

var goalStatusLabels = map[string]string{
	"not_applicable": "不适用（无目标节点）",
	"met":            "全部达成",
	"partial":        "部分达成",
	"unmet":          "未达成",
}

var finishReasonLabels = map[string]string{
	"completed":        "目标经证据证明达成",
	"timeout":          "墙钟时限到期",
	"budget_exhausted": "轮次或预算耗尽",
	"user_stopped":     "人工停止",
	"manual_finish":    "人工收尾（目标未经证明）",
	"failed":           "执行故障",
}

type findingView struct {
	VulnClass    string
	Name         string
	Severity     string
	Summary      string
	PoC          string
	Reproduction db.Reproduction
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass    string           `json:"vulnclass"`
		Name         string           `json:"name"`
		Severity     string           `json:"severity"`
		Summary      string           `json:"summary"`
		Reproduction *db.Reproduction `json:"reproduction"`
		Evidence     struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	view := findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC}
	if p.Reproduction != nil {
		view.Reproduction = *p.Reproduction
	}
	return view
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))
	goalStatus := nz(in.GoalStatus, "unknown")
	if label := goalStatusLabels[in.GoalStatus]; label != "" {
		goalStatus = label
	}
	fmt.Fprintf(&b, "- **目标达成状态**：%s\n", goalStatus)
	if in.FinishReason != "" {
		reason := finishReasonLabels[in.FinishReason]
		if reason == "" {
			reason = in.FinishReason
		}
		fmt.Fprintf(&b, "- **任务结束原因**：%s\n", reason)
	}
	b.WriteString("\n")

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			writeReproductionMarkdown(&b, f.Reproduction)
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	writeEvidenceVerification(&b, in)

	return b.String()
}

// writeEvidenceVerification appends the per-finding quote check section. Matching
// only says the excerpt occurs in the cited evidence; it does not confirm the
// vulnerability itself.
func writeEvidenceVerification(b *strings.Builder, in Input) {
	b.WriteString("## 证据引用核验\n\n")
	b.WriteString("核验只说明报告引用是否命中证据原文，不代表漏洞已确认。\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_未提供引用核验。_\n\n")
		return
	}
	for i, n := range in.Findings {
		f := parseFinding(n)
		fmt.Fprintf(b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
		quotes := in.EvidenceQuotes[n.ID]
		if len(quotes) == 0 {
			b.WriteString("_未提供引用核验。_\n\n")
			continue
		}
		b.WriteString("| 引用 | 状态 | 模式 | 原因 |\n| --- | --- | --- | --- |\n")
		for _, q := range quotes {
			mode := nz(q.MatchMode, "-")
			reason := nz(q.Reason, "-")
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", escapeMarkdownCell(q.Ref), q.MatchStatus, escapeMarkdownCell(mode), escapeMarkdownCell(reason))
		}
		b.WriteString("\n")
	}
}

func escapeMarkdownCell(value string) string {
	value = strings.ReplaceAll(value, "|", "\\|")
	return strings.ReplaceAll(value, "\n", " ")
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
