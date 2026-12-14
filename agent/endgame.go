package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ProgressStore reads the task's trusted-progress and provider-health summary.
type ProgressStore interface {
	TaskProgressSummary(taskID int64) (db.TaskProgressSummary, error)
}

// SetProgressStore wires the terminal/stall summary source.
func (t *ToolSet) SetProgressStore(s ProgressStore) { t.progress = s }

// EndgameSummary is the planner-facing terminal recommendation.
type EndgameSummary struct {
	StalledMinutes                  int                 `json:"stalled_minutes"`
	PostProgressTokens              int64               `json:"post_progress_tokens"`
	PostProgressWorkerMS            int64               `json:"post_progress_worker_ms"`
	PostProgressWorkerMSApproximate bool                `json:"post_progress_worker_ms_approximate"`
	RetryWaitMS                     int64               `json:"retry_wait_ms"`
	Recommendation                  string              `json:"recommendation"`
	Reason                          string              `json:"reason"`
	LastProgressAt                  string              `json:"last_progress_at,omitempty"`
	ProviderHealth                  []db.ProviderHealth `json:"provider_health"`
	Gate                            string              `json:"gate,omitempty"`
}

func (t *ToolSet) endgameOverview() (EndgameSummary, error) {
	summary := EndgameSummary{
		Recommendation: "continue",
		ProviderHealth: []db.ProviderHealth{},
	}
	if t == nil || t.progress == nil || t.taskID <= 0 {
		return summary, nil
	}
	progress, err := t.progress.TaskProgressSummary(t.taskID)
	if err != nil {
		return summary, err
	}
	summary.StalledMinutes = progress.StalledMinutes
	summary.PostProgressTokens = progress.PostProgressTokens
	summary.PostProgressWorkerMS = progress.PostProgressWorkerMS
	summary.PostProgressWorkerMSApproximate = progress.PostProgressWorkerMSApproximate
	summary.RetryWaitMS = progress.RetryWaitMS
	summary.ProviderHealth = progress.ProviderHealth
	if progress.LastTrustedProgressAt != nil {
		summary.LastProgressAt = progress.LastTrustedProgressAt.UTC().Format(time.RFC3339)
	}
	//新增目标或人工确认依赖本身是新的进度起点：停滞分钟数从该事件重新计算，
	//不沿用旧时钟。只缩短、不放大——已有更近的可信进度仍然优先。仅在停滞已到
	//判定阈值附近时才读图，避免每轮多付两次节点扫描。
	if summary.StalledMinutes >= 15 {
		summary.StalledMinutes = t.effectiveStalledMinutes(summary.StalledMinutes)
	}

	if terminated, reason := t.platformSettled(); terminated {
		summary.Recommendation = "settle"
		summary.Gate = "settle"
		summary.Reason = reason
		summary.Reason = appendProviderCooldown(summary.Reason, progress.ProviderHealth)
		return summary, nil
	}

	// 停滞判定看「有内容可等」的意图总数：running + waiting + paused。等待
	// （retry 退避/依赖）与暂停（need_human）都不是停滞，规划者提示词也不该
	// 因为 running==0 就要求取消它们。读失败时不把计数当成 0，避免误判冷却。
	running, waiting, paused := 0, 0, 0
	if t.ts != nil {
		if n, err := t.ts.CountRunningIntents(); err == nil {
			running = n
		} else {
			running = 1 // do not cooldown on an unreadable intent count
		}
		if n, err := t.ts.CountWaitingIntents(); err == nil {
			waiting = n
		} else {
			waiting = 1
		}
		if list, err := t.ts.ListPausedIntents(); err == nil {
			paused = len(list)
		} else {
			paused = 1
		}
	}
	active := running + waiting + paused
	lateBudget := false
	if stage := t.budgetStage(); stage != nil {
		lateBudget = stage["stage"] == "late"
	}
	if waiting > 0 || paused > 0 {
		summary.Reason = fmt.Sprintf("有 %d 个意图在等待重试/依赖、%d 个意图等待人工（running=%d）；属于合理等待，不按停滞收口",
			waiting, paused, running)
		summary.Reason = appendProviderCooldown(summary.Reason, progress.ProviderHealth)
		return summary, nil
	}
	switch {
	case summary.StalledMinutes >= 15 && progress.PostProgressTokens >= 5_000_000:
		summary.Recommendation = "settle"
		summary.Gate = "settle"
		summary.Reason = fmt.Sprintf("最近 %d 分钟无新增可信进度/独立漏洞，之后又消耗 %d token；超过 post-progress 硬上限，停止扩张并收尾",
			summary.StalledMinutes, progress.PostProgressTokens)
	case summary.StalledMinutes >= 60 && progress.PostProgressTokens >= 1_000_000:
		summary.Recommendation = "settle"
		summary.Gate = "settle"
		summary.Reason = fmt.Sprintf("最近 %d 分钟无新增可信进度/独立漏洞，之后又消耗 %d token；停止扩张并收尾",
			summary.StalledMinutes, progress.PostProgressTokens)
	case summary.StalledMinutes >= 30 && (progress.PostProgressTokens >= 250_000 || active == 0):
		summary.Recommendation = "cooldown"
		summary.Gate = "cleanup"
		summary.Reason = fmt.Sprintf("最近 %d 分钟无新增可信进度，后消耗 %d token；先取消/清理旧意图和通道，不再派同类目标",
			summary.StalledMinutes, progress.PostProgressTokens)
	case lateBudget && summary.StalledMinutes >= 30:
		summary.Recommendation = "settle"
		summary.Gate = "settle"
		summary.Reason = fmt.Sprintf("预算阶段已到 late 且停滞 %d 分钟；先做证据、清理与收尾", summary.StalledMinutes)
	default:
		summary.Reason = "仍有可信进度或尚未达到冷却阈值"
	}
	summary.Reason = appendProviderCooldown(summary.Reason, progress.ProviderHealth)
	return summary, nil
}

// effectiveStalledMinutes shortens the stall window when a new goal or a
// confirmed dependency started a fresh progress clock. Both events are read from
// the graph, so the reset survives a process restart instead of living in
// per-process memory. The window never grows: a trusted progress event after the
// reset still wins.
func (t *ToolSet) effectiveStalledMinutes(stalled int) int {
	reset := t.stallClockResetAt()
	if reset.IsZero() {
		return stalled
	}
	minutes := int(time.Since(reset).Minutes())
	if minutes < 0 {
		minutes = 0
	}
	if minutes < stalled {
		return minutes
	}
	return stalled
}

// stallClockResetAt returns the newest progress-start marker: a goal node creation
// (set_goals adds new objectives as open goals) or an operator dependency approval
// persisted in an intent payload.
func (t *ToolSet) stallClockResetAt() time.Time {
	if t == nil || t.ts == nil || t.taskID <= 0 {
		return time.Time{}
	}
	var reset time.Time
	if goals, err := t.ts.ListByKind(db.KindGoal, 200); err == nil {
		for _, goal := range goals {
			if !goal.Inherited && goal.CreatedAt.After(reset) {
				reset = goal.CreatedAt
			}
		}
	}
	if intents, err := t.ts.ListByKind(db.KindIntent, 200); err == nil {
		for _, intent := range intents {
			var payload struct {
				Approvals map[string]struct {
					At string `json:"at"`
				} `json:"dependency_approvals"`
			}
			if json.Unmarshal(intent.Payload, &payload) != nil {
				continue
			}
			for _, approval := range payload.Approvals {
				at, err := time.Parse(time.RFC3339, strings.TrimSpace(approval.At))
				if err == nil && at.After(reset) {
					reset = at
				}
			}
		}
	}
	return reset
}

func appendProviderCooldown(reason string, providers []db.ProviderHealth) string {
	now := time.Now().UTC()
	parts := make([]string, 0, len(providers))
	for _, provider := range providers {
		if provider.OpenUntil == nil || !now.Before(*provider.OpenUntil) {
			continue
		}
		name := strings.TrimSpace(provider.Name)
		if name == "" {
			name = fmt.Sprintf("#%d", provider.ProfileID)
		}
		parts = append(parts, fmt.Sprintf("%s 冷却至 %s", name, provider.OpenUntil.UTC().Format(time.RFC3339)))
	}
	if len(parts) == 0 {
		return reason
	}
	return reason + "；供应商冷却：" + strings.Join(parts, "、")
}

// platformSettled reuses the existing platform-termination detector and the
// all-goals-complete state. Target-side invalid_state is not platform termination.
func (t *ToolSet) platformSettled() (bool, string) {
	if t == nil || t.ts == nil {
		return false, ""
	}
	goals, err := t.ts.ListByKind(db.KindGoal, 100)
	if err == nil && len(goals) > 0 {
		allClosed := true
		for _, goal := range goals {
			if goal.State == "open" {
				allClosed = false
				break
			}
		}
		if allClosed {
			return true, "所有目标已完成，停止新增执行意图并收尾"
		}
	}
	maxID, err := t.ts.ActivityMaxID()
	if err != nil || maxID <= 0 {
		return false, ""
	}
	since := maxID - 50
	if since < 0 {
		since = 0
	}
	activities, _, err := t.ts.ActivityList(nil, since, 50)
	if err != nil {
		return false, ""
	}
	for _, activity := range activities {
		if activity.Kind != "tool_result" && activity.Kind != "result" && activity.Kind != "fact" {
			continue
		}
		if ReportsEnvironmentTermination(strings.ToLower(activity.Summary)) {
			return true, "检测到平台结束信号，立即停止网络动作并执行提交、关闭与收尾"
		}
	}
	return false, ""
}

func (s EndgameSummary) compact() map[string]any {
	out := map[string]any{
		"stalled_minutes": s.StalledMinutes, "post_progress_tokens": s.PostProgressTokens,
		"post_progress_worker_ms":             s.PostProgressWorkerMS,
		"post_progress_worker_ms_approximate": s.PostProgressWorkerMSApproximate,
		"retry_wait_ms":                       s.RetryWaitMS, "recommendation": s.Recommendation,
		"reason": s.Reason, "gate": s.Gate,
	}
	if s.LastProgressAt != "" {
		out["last_progress_at"] = s.LastProgressAt
	}
	providers := make([]map[string]any, 0, len(s.ProviderHealth))
	for _, provider := range s.ProviderHealth {
		item := map[string]any{
			"profile_id": provider.ProfileID, "name": provider.Name, "model": provider.Model,
			"fails": provider.Fails, "trips": provider.Trips,
			"last_error": truncRunesValue(provider.LastError, 160),
		}
		if provider.OpenUntil != nil {
			item["open_until"] = provider.OpenUntil.UTC().Format(time.RFC3339)
		}
		providers = append(providers, item)
	}
	out["provider_health"] = providers
	return out
}

// endgameGate refuses intent phases that contradict the current terminal gate.
// A human operator is exempt: resource gating must not override the person who
// decides to send one more verification intent; the guard and approval records
// audit that call instead. Planner, worker and triage stay gated.
func (t *ToolSet) endgameGate(phase string) error {
	if t == nil || t.progress == nil || t.taskID <= 0 {
		return nil
	}
	if t.worker == "human" {
		return nil
	}
	summary, err := t.endgameOverview()
	if err != nil {
		return nil
	}
	phase = strings.ToLower(strings.TrimSpace(phase))
	switch summary.Gate {
	case "settle":
		switch phase {
		case "cleanup", "evidence", "verification":
			return nil
		default:
			return fmt.Errorf("终局门禁（settle）：%s；只允许 cleanup/evidence/verification 意图，拒绝 phase=%q", summary.Reason, phase)
		}
	case "cleanup":
		switch phase {
		case "exploitation", "lateral", "objective":
			return fmt.Errorf("终局门禁（cooldown）：%s；拒绝 phase=%q", summary.Reason, phase)
		}
	}
	return nil
}
