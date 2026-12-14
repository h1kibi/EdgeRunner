package agent

import "strings"

// Stable platform lifecycle/error codes. They keep platform termination, rate
// limiting, capacity shortage and duplicate submission distinct from a target's
// own 409/429 response.
const (
	PlatformSignalNone            = ""
	PlatformSignalAlreadyFinished = "already_finished"
	PlatformSignalPlatformStopped = "platform_stopped"
	PlatformSignalRateLimited     = "rate_limited"
	PlatformSignalCapacity        = "capacity_exhausted"
	PlatformSignalDuplicateSubmit = "duplicate_submission"
)

// PlatformSignal classifies lowered tool/fact text. Callers keep the original
// text; this only supplies a stable code for decisions and reporting.
func PlatformSignal(lowered string) string {
	text := strings.ToLower(strings.TrimSpace(lowered))
	if text == "" {
		return PlatformSignalNone
	}
	if strings.Contains(text, "already finished") || strings.Contains(text, "already_finished") {
		return PlatformSignalAlreadyFinished
	}
	if strings.Contains(text, "环境") &&
		(strings.Contains(text, "已整体停止") || strings.Contains(text, "已停止") ||
			strings.Contains(text, "已关停") || strings.Contains(text, "已关闭")) {
		return PlatformSignalPlatformStopped
	}
	if strings.Contains(text, "invalid_state") &&
		(strings.Contains(text, "平台") || strings.Contains(text, "platform") || strings.Contains(text, "环境")) {
		return PlatformSignalPlatformStopped
	}
	if strings.Contains(text, "409") &&
		(strings.Contains(text, "平台") || strings.Contains(text, "platform")) {
		return PlatformSignalPlatformStopped
	}
	if strings.Contains(text, "429") || strings.Contains(text, "rate limit") ||
		strings.Contains(text, "rate_limit") || strings.Contains(text, "限流") {
		return PlatformSignalRateLimited
	}
	if strings.Contains(text, "capacity") || strings.Contains(text, "no slots") ||
		strings.Contains(text, "容量不足") || strings.Contains(text, "没有可用槽位") {
		return PlatformSignalCapacity
	}
	if strings.Contains(text, "duplicate submission") || strings.Contains(text, "already submitted") ||
		strings.Contains(text, "重复提交") || strings.Contains(text, "重复上报") {
		return PlatformSignalDuplicateSubmit
	}
	return PlatformSignalNone
}
