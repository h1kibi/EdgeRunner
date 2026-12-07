package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 最近阻塞的稳定分类。空字符串表示最近没有可识别的阻塞。
const (
	blockerPolicy                 = "policy"
	blockerChannel                = "channel"
	blockerNetwork                = "network"
	blockerModel                  = "model"
	blockerAuthRateLimit          = "auth_rate_limit"
	blockerAttackSurfaceExhausted = "attack_surface_exhausted"
)

type blockerPattern struct {
	label string
	terms []string
}

// channelFailureTerms is shared by the blocker classifier and the per-run
// channel-failure counter, so both agree on what a channel failure is.
var channelFailureTerms = []string{"paused_by_proxy", "通道故障", "会话不健康"}

// blockerPatterns 是确定性的分类表，顺序即优先级：授权/配置缺口优先于通道、
// 模型与网络故障、认证限流和攻击面穷尽。
var blockerPatterns = []blockerPattern{
	{blockerPolicy, []string{"allow_not_configured", "envelope_not_configured", "预授权内网范围", "未配置预授权"}},
	{blockerChannel, channelFailureTerms},
	{blockerModel, []string{"provider_failure", "provider_error", "模型错误", "模型调用失败", "余额不足", "insufficient balance", "invalid api key"}},
	{blockerNetwork, []string{"connection refused", "connection reset", "i/o timeout", "no such host", "network is unreachable", "tls handshake", "网络错误", "网络异常", "连接超时", "连接被拒"}},
	{blockerAuthRateLimit, []string{"429", "rate limit", "rate_limit", "限流", "熔断"}},
	{blockerAttackSurfaceExhausted, []string{"穷尽", "attack_surface_exhausted"}},
}

func activityText(activity db.Activity) string {
	return strings.ToLower(activity.Tool + "\n" + activity.Summary + "\n" + activity.Detail)
}

func matchesAnyTerm(text string, terms []string) bool {
	for _, term := range terms {
		if strings.Contains(text, term) {
			return true
		}
	}
	return false
}

func firstBlockerLabel(texts []string) string {
	for _, pattern := range blockerPatterns {
		for _, text := range texts {
			if matchesAnyTerm(text, pattern.terms) {
				return pattern.label
			}
		}
	}
	return ""
}

// classifyLastBlocker 从最近活动、guard 归因和目标健康推导最短稳定阻塞标签。
func classifyLastBlocker(activities []db.Activity, attributions map[string]int, targets []map[string]any) string {
	texts := make([]string, len(activities))
	for i := range activities {
		texts[i] = activityText(activities[i])
	}
	if label := firstBlockerLabel(texts); label != "" {
		return label
	}
	if guardAttributionBlocked(attributions) {
		return blockerAuthRateLimit
	}
	for _, target := range targets {
		if targetAttackSurfaceExhausted(target) {
			return blockerAttackSurfaceExhausted
		}
	}
	return ""
}

// RunBlockerSummary is the read-only classification of one finished run's
// blocking signals. The server uses it to record channel failures without
// duplicating the classification rules.
type RunBlockerSummary struct {
	Label              string
	ChannelFailures    int
	LastChannelFailure string
}

// SuppressesUnproductive reports whether the run failed on an external fault
// (policy, channel, network or model error) rather than producing nothing. Such
// a run is recorded separately and must not increase the unproductive streak.
func (s RunBlockerSummary) SuppressesUnproductive() bool {
	switch s.Label {
	case blockerPolicy, blockerChannel, blockerNetwork, blockerModel:
		return true
	default:
		return false
	}
}

// countsAsRunFailure keeps failure counting to result/error rows: a tool_use
// row carries the attempted command, not the observed failure.
func countsAsRunFailure(kind string) bool {
	switch kind {
	case "", "tool_result", "result", "error":
		return true
	default:
		return false
	}
}

// ClassifyRunBlockers classifies one run's activities for checkpoint handoff.
func ClassifyRunBlockers(activities []db.Activity) RunBlockerSummary {
	texts := make([]string, len(activities))
	for i := range activities {
		texts[i] = activityText(activities[i])
	}
	summary := RunBlockerSummary{Label: firstBlockerLabel(texts)}
	for i, activity := range activities {
		if !countsAsRunFailure(activity.Kind) || !matchesAnyTerm(texts[i], channelFailureTerms) {
			continue
		}
		summary.ChannelFailures++
		description := firstLine(activity.Summary, 160)
		if description == "" {
			description = firstLine(activity.Detail, 160)
		}
		if description != "" {
			summary.LastChannelFailure = description
		}
	}
	return summary
}

func guardAttributionBlocked(attributions map[string]int) bool {
	for key, count := range attributions {
		if count <= 0 {
			continue
		}
		key = strings.ToLower(key)
		if strings.Contains(key, "429") || strings.Contains(key, "rate_limit") ||
			strings.Contains(key, "限流") || strings.Contains(key, "熔断") {
			return true
		}
	}
	return false
}

func targetAttackSurfaceExhausted(target map[string]any) bool {
	state, _ := target["state"].(string)
	if state == db.TargetStateParked {
		return true
	}
	reason, _ := target["reason"].(string)
	return strings.Contains(reason, "穷尽") || strings.Contains(strings.ToLower(reason), "exhaust")
}

// lastBlockerWith 复用已计算的目标健康快照，避免概览里重复查询。
func (t *ToolSet) lastBlockerWith(targets []map[string]any) string {
	if t == nil || t.ts == nil {
		return ""
	}
	activities, _ := t.ts.RecentActivities(0, 100)
	var attributions map[string]int
	if t.guardAttributions != nil {
		attributions = t.guardAttributions()
	}
	return classifyLastBlocker(activities, attributions, targets)
}

// lastBlocker 用于 Worker 战术上下文等没有现成目标健康快照的调用点。
func (t *ToolSet) lastBlocker() string {
	if t == nil || t.ts == nil {
		return ""
	}
	return t.lastBlockerWith(t.targetHealthOverview(8))
}
