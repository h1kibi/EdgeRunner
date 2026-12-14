// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"path"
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
	// report. A finding with no entry is rendered as "没有引用核验记录".
	EvidenceQuotes map[int64][]db.FindingEvidenceQuote
	// EvidenceQuotesError keeps a failed quote read distinct from an empty set:
	// a read failure cannot be read as "the report cites no evidence".
	EvidenceQuotesError string
	// Cleanup is the task's channel/cleanup inventory. CleanupSummary comes from
	// the complete SQL counts; Cleanup is a bounded page. CleanupError keeps a
	// failed inventory read distinct from an empty list.
	Cleanup        []db.TaskChannel
	CleanupSummary *db.TaskChannelSummary
	CleanupError   string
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
	TriageState  string
	Reproduction db.Reproduction
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass    string           `json:"vulnclass"`
		Name         string           `json:"name"`
		Severity     string           `json:"severity"`
		Summary      string           `json:"summary"`
		TriageState  string           `json:"triage_state"`
		Reproduction *db.Reproduction `json:"reproduction"`
		Evidence     struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	view := findingView{
		VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity,
		Summary: p.Summary, PoC: p.Evidence.PoC, TriageState: p.TriageState,
	}
	if p.Reproduction != nil {
		view.Reproduction = *p.Reproduction
	}
	return view
}

// triageGroup folds the finding payload verdict into the three report sections.
// A missing verdict is not a confirmation, so it belongs to the review group.
func triageGroup(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "confirmed":
		return "confirmed"
	case "rejected", "false_positive":
		return "excluded"
	default:
		return "review"
	}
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

	fs := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		fs = append(fs, parseFinding(n))
	}

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	confirmedFindings, reviewFindings, excludedFindings := 0, 0, 0
	for _, f := range fs {
		switch triageGroup(f.TriageState) {
		case "confirmed":
			confirmedFindings++
		case "excluded":
			excludedFindings++
		default:
			reviewFindings++
		}
	}
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", confirmedFindings)
	fmt.Fprintf(&b, "- 待复核（未确认）：**%d** 个\n", reviewFindings)
	fmt.Fprintf(&b, "- 已排除：**%d** 个\n", excludedFindings)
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
	if len(fs) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		groups := map[string][]findingView{}
		for _, f := range fs {
			key := triageGroup(f.TriageState)
			groups[key] = append(groups[key], f)
		}
		number := 0
		for _, group := range []struct{ key, title string }{
			{"confirmed", "已确认发现"},
			{"review", "待复核发现（未确认）"},
			{"excluded", "已排除发现"},
		} {
			items := groups[group.key]
			if len(items) == 0 {
				continue
			}
			sort.SliceStable(items, func(i, j int) bool { return sevRank[items[i].Severity] < sevRank[items[j].Severity] })
			fmt.Fprintf(&b, "### %s\n\n", group.title)
			for _, f := range items {
				number++
				fmt.Fprintf(&b, "#### %d. [%s] %s\n\n", number, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
				fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
				writeReproductionMarkdown(&b, f.Reproduction)
				if f.PoC != "" {
					fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
				}
			}
		}
	}

	writeCleanup(&b, in)
	writeEvidenceVerification(&b, in)

	return b.String()
}

// writeCleanup renders the target-side cleanup inventory. "cleaned" means a
// human or agent confirmed the resource is gone; "closed" only says the local
// transport was closed and still needs target-side confirmation.
func writeCleanup(b *strings.Builder, in Input) {
	b.WriteString("## 清理与残留\n\n")
	if in.CleanupError != "" {
		fmt.Fprintf(b, "_清理台账读取失败：%s；不能据此认为没有残留。_\n\n", in.CleanupError)
		return
	}
	total := len(in.Cleanup)
	counts := map[string]int{}
	if in.CleanupSummary != nil {
		total = in.CleanupSummary.Total
		counts = map[string]int{
			"active": in.CleanupSummary.Active, "verified": in.CleanupSummary.Verified,
			"capability_unverified": in.CleanupSummary.CapabilityUnverified,
			"expired":               in.CleanupSummary.Expired,
			"closed":                in.CleanupSummary.Closed,
			"cleaned":               in.CleanupSummary.Cleaned,
			"cleanup_required":      in.CleanupSummary.CleanupRequired,
		}
	} else {
		for _, channel := range in.Cleanup {
			counts[channel.State]++
			if channel.CleanupRequired && channel.State != "cleaned" {
				counts["cleanup_required"]++
			}
		}
	}
	if total == 0 && len(in.Cleanup) == 0 {
		b.WriteString("_未登记目标侧资源。_\n\n")
		return
	}
	fmt.Fprintf(b, "- 台账条目：**%d** 个；已确认清理：**%d** 个；待确认清理：**%d** 个\n",
		total, counts["cleaned"], counts["cleanup_required"])
	if counts["closed"] > 0 {
		fmt.Fprintf(b, "- 已关闭本地传输但目标侧未确认：**%d** 个（closed 不等于 cleaned）\n", counts["closed"])
	}
	pending := make([]db.TaskChannel, 0, len(in.Cleanup))
	for _, channel := range in.Cleanup {
		if channel.CleanupRequired && channel.State != "cleaned" {
			pending = append(pending, channel)
		}
	}
	if counts["cleanup_required"] == 0 {
		b.WriteString("\n台账没有待确认清理项。\n\n")
		return
	}
	if len(pending) == 0 {
		b.WriteString("\n待清理项不在本页窗口内；请按通道台账继续核对，不能据此认为已完成清理。\n\n")
		return
	}
	b.WriteString("\n**未完成清理的资源：**\n\n")
	b.WriteString("| 类别 | 名称 | 状态 | 责任人 | 无法清理原因 | 清理说明 |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, channel := range pending {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n",
			mdCell(channel.Kind), mdCell(channel.Name), mdCell(channel.State),
			mdCell(nz(channel.Owner, "未指定")), mdCell(channel.CleanupBlockedReason),
			mdCell(channel.CleanupNote))
	}
	if len(pending) < counts["cleanup_required"] {
		fmt.Fprintf(b, "\n_仅显示 %d/%d 条待清理项。_\n", len(pending), counts["cleanup_required"])
	}
	b.WriteString("\n")
}

// mdCell keeps a table cell on one line and escapes the column separator. Every
// Markdown table row uses this helper so pipes, CR and LF cannot split a row.
func mdCell(value string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), "|", "\\|")
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

// writeEvidenceVerification appends the per-finding quote check section. Matching
// only says the excerpt occurs in the cited evidence; it does not confirm the
// vulnerability itself.
func writeEvidenceVerification(b *strings.Builder, in Input) {
	b.WriteString("## 证据引用核验\n\n")
	b.WriteString("核验只说明报告引用是否命中证据原文，不代表漏洞已确认。\n\n")
	if in.EvidenceQuotesError != "" {
		fmt.Fprintf(b, "_引用核验读取失败：%s；不能据此认为没有引用。_\n\n", in.EvidenceQuotesError)
		return
	}
	if len(in.Findings) == 0 {
		b.WriteString("_没有发现记录，因此没有引用核验。_\n\n")
		return
	}
	for i, n := range in.Findings {
		f := parseFinding(n)
		fmt.Fprintf(b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
		quotes := in.EvidenceQuotes[n.ID]
		if len(quotes) == 0 {
			b.WriteString("_没有引用核验记录。_\n\n")
			continue
		}
		b.WriteString("| 引用 | 状态 | 模式 | 原因 |\n| --- | --- | --- | --- |\n")
		for _, q := range quotes {
			mode := nz(q.MatchMode, "-")
			reason := nz(q.Reason, "-")
			fmt.Fprintf(b, "| %s | %s | %s | %s |\n", mdCell(q.Ref), q.MatchStatus, mdCell(mode), mdCell(reason))
		}
		b.WriteString("\n")
	}
}

// SafeExportFilename reapplies the sanitizing FindingFilename performs. A
// redaction replacement such as credential:<id> can put ':' back into the name,
// and ':' is not legal in a Windows filename.
func SafeExportFilename(name string) string {
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
