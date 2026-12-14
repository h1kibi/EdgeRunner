package egress

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const authLimiterNotice = "【ARTEX 平台管控·非目标防御】"

type authAttempt struct {
	at      time.Time
	status  int
	bodyLen int64
}

type authEntry struct {
	attempts []authAttempt
}

// AuthLimiter 按任务、主机与路径统计认证请求，识别同一响应持续重复的认证风暴。
type AuthLimiter struct {
	mu          sync.Mutex
	window      time.Duration
	maxAttempts int
	entries     map[string]*authEntry
}

// NewAuthLimiter 创建认证限流器。参数非正时使用 60 秒窗口与 40 次上限。
func NewAuthLimiter(window time.Duration, maxAttempts int) *AuthLimiter {
	if window <= 0 {
		window = 60 * time.Second
	}
	if maxAttempts <= 0 {
		maxAttempts = 40
	}
	return &AuthLimiter{
		window:      window,
		maxAttempts: maxAttempts,
		entries:     make(map[string]*authEntry),
	}
}

func authKey(taskID int64, host, path string) string {
	return fmt.Sprintf("%d|%s|%s", taskID, normalizeAuthHost(host), normalizeAuthPath(path))
}

func normalizeAuthHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func normalizeAuthPath(path string) string {
	value := strings.TrimSpace(path)
	if idx := strings.IndexAny(value, "?#"); idx >= 0 {
		value = value[:idx]
	}
	if value == "" {
		value = "/"
	}
	return value
}

func (l *AuthLimiter) pruneLocked(entry *authEntry, now time.Time) {
	cutoff := now.Add(-l.window)
	first := 0
	for first < len(entry.attempts) && !entry.attempts[first].at.After(cutoff) {
		first++
	}
	if first > 0 {
		entry.attempts = append([]authAttempt(nil), entry.attempts[first:]...)
	}
}

// Check 判断当前请求是否应被认证限流拦截。
func (l *AuthLimiter) Check(taskID int64, host, path string) (bool, string) {
	key := authKey(taskID, host, path)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.entries[key]
	if !ok {
		return true, ""
	}
	l.pruneLocked(entry, now)
	if len(entry.attempts) == 0 {
		delete(l.entries, key)
		return true, ""
	}
	if len(entry.attempts) < l.maxAttempts {
		return true, ""
	}
	type bucket struct {
		status  int
		bodyLen int64
	}
	counts := make(map[bucket]int, len(entry.attempts))
	top := 0
	for _, attempt := range entry.attempts {
		b := bucket{status: attempt.status, bodyLen: attempt.bodyLen / 64}
		counts[b]++
		if counts[b] > top {
			top = counts[b]
		}
	}
	if top*100 < len(entry.attempts)*80 {
		return true, ""
	}
	cooldown := time.Until(entry.attempts[0].at.Add(l.window))
	if cooldown < time.Second {
		cooldown = time.Second
	}
	return false, fmt.Sprintf(
		"%s同一登录面在 %s 窗口内出现 %d 次相同响应，认证请求已暂停 %s。该响应由 EdgeRunner 平台生成，不对目标发起请求。",
		authLimiterNotice,
		l.window.Round(time.Second),
		len(entry.attempts),
		cooldown.Round(time.Second),
	)
}

// Record 记录一次认证请求的响应特征，用于后续 Check 判定。
func (l *AuthLimiter) Record(taskID int64, host, path string, statusCode int, bodyLen int64) {
	key := authKey(taskID, host, path)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.entries[key]
	if !ok {
		entry = &authEntry{}
		l.entries[key] = entry
	}
	l.pruneLocked(entry, now)
	entry.attempts = append(entry.attempts, authAttempt{at: now, status: statusCode, bodyLen: bodyLen})
}
