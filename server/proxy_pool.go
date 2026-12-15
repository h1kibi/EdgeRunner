package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/vault"
	"github.com/Autumn-27/artex/traffic"
)

const (
	settingProxyPoolEntries    = "proxy_pool_entries"
	settingProxyPoolSettings   = "proxy_pool_settings"
	settingProxyPoolActiveID   = "proxy_pool_active_id"
	settingProxyPoolSwitches   = "proxy_pool_switches"
	settingProxyPoolPausedTask = "proxy_pool_paused_tasks"

	proxyPoolMaxSwitches = 50
)

const (
	ProxyHealthHealthy = "healthy"
	ProxyHealthCooling = "unhealthy-cooling"
	ProxyHealthUnknown = "unknown"

	ProxyRotateSequential = "sequential"
	ProxyRotateRandom     = "random"
)

var (
	errProxyPoolNotFound = errors.New("代理条目不存在")
	errProxyPoolInvalid  = errors.New("代理池参数无效")
)

// ProxyPoolEntry is one upstream proxy. URL keeps the complete original value
// (including credentials) for persistence and dialing; HTTP responses always use
// ProxyPoolEntryView with a masked URL.
type ProxyPoolEntry struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	URL                 string `json:"url,omitempty"`
	URLSealed           string `json:"url_sealed,omitempty"`
	Enabled             bool   `json:"enabled"`
	Health              string `json:"health"`
	LastCheckedAt       int64  `json:"last_checked_at"`
	LatencyMs           int64  `json:"latency_ms"`
	ExitIP              string `json:"exit_ip"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastError           string `json:"last_error"`
	CooldownUntil       int64  `json:"cooldown_until,omitempty"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

type ProxyPoolEntryView struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	URL                 string `json:"url"`
	Enabled             bool   `json:"enabled"`
	Health              string `json:"health"`
	LastCheckedAt       int64  `json:"last_checked_at"`
	LatencyMs           int64  `json:"latency_ms"`
	ExitIP              string `json:"exit_ip"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastError           string `json:"last_error"`
	CooldownUntil       int64  `json:"cooldown_until,omitempty"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

type ProxyPoolSettings struct {
	ProbeURL                   string `json:"probe_url"`
	RotateTimedEnabled         bool   `json:"rotate_timed_enabled"`
	RotateIntervalSeconds      int    `json:"rotate_interval_seconds"`
	RotateOnFailure            bool   `json:"rotate_on_failure"`
	RotateStrategy             string `json:"rotate_strategy"`
	HealthFailThreshold        int    `json:"health_fail_threshold"`
	HealthCooldownSeconds      int    `json:"health_cooldown_seconds"`
	HealthCheckIntervalSeconds int    `json:"health_check_interval_seconds"`
}

type ProxyPoolSettingsPatch struct {
	ProbeURL                   *string `json:"probe_url"`
	RotateTimedEnabled         *bool   `json:"rotate_timed_enabled"`
	RotateIntervalSeconds      *int    `json:"rotate_interval_seconds"`
	RotateOnFailure            *bool   `json:"rotate_on_failure"`
	RotateStrategy             *string `json:"rotate_strategy"`
	HealthFailThreshold        *int    `json:"health_fail_threshold"`
	HealthCooldownSeconds      *int    `json:"health_cooldown_seconds"`
	HealthCheckIntervalSeconds *int    `json:"health_check_interval_seconds"`
}

type ProxySwitchRecord struct {
	At       int64  `json:"at"`
	Reason   string `json:"reason"`
	FromID   int64  `json:"from_id,omitempty"`
	FromName string `json:"from_name,omitempty"`
	ToID     int64  `json:"to_id,omitempty"`
	ToName   string `json:"to_name,omitempty"`
	ToURL    string `json:"to_url,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

type ProxyPoolEntryInput struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled *bool  `json:"enabled"`
}

type ProxyPoolImportResult struct {
	Index int    `json:"index"`
	Name  string `json:"name,omitempty"`
	OK    bool   `json:"ok"`
	ID    int64  `json:"id,omitempty"`
	Error string `json:"error,omitempty"`
}

type ProxyPoolTestResult struct {
	OK        bool                `json:"ok"`
	LatencyMs int64               `json:"latency_ms"`
	ExitIP    string              `json:"exit_ip"`
	Error     string              `json:"error,omitempty"`
	Health    string              `json:"health,omitempty"`
	Entry     *ProxyPoolEntryView `json:"entry,omitempty"`
}

type ProxyPoolPayload struct {
	Entries        []ProxyPoolEntryView `json:"entries"`
	ActiveID       int64                `json:"active_id"`
	Settings       ProxyPoolSettings    `json:"settings"`
	Switches       []ProxySwitchRecord  `json:"switches"`
	EffectiveProxy string               `json:"effective_proxy"`
	FallbackProxy  string               `json:"fallback_proxy"`
	GlobalProxy    string               `json:"global_proxy"`
	Status         string               `json:"status"`
	AvailableCount int                  `json:"available_count"`
	PausedTaskIDs  []string             `json:"paused_task_ids"`
}

type proxyPool struct {
	mu           sync.Mutex
	pg           *pgdb.DB
	vault        *vault.Vault
	entries      []ProxyPoolEntry
	settings     ProxyPoolSettings
	activeID     int64
	switches     []ProxySwitchRecord
	lastProbeAt  time.Time
	lastRotateAt time.Time
	lastWarnAt   time.Time
	now          func() time.Time
}

func defaultProxyPoolSettings() ProxyPoolSettings {
	return ProxyPoolSettings{
		ProbeURL:                   "",
		RotateTimedEnabled:         false,
		RotateIntervalSeconds:      300,
		RotateOnFailure:            false,
		RotateStrategy:             ProxyRotateSequential,
		HealthFailThreshold:        3,
		HealthCooldownSeconds:      60,
		HealthCheckIntervalSeconds: 30,
	}
}

func newProxyPool(pg *pgdb.DB, v *vault.Vault) *proxyPool {
	p := &proxyPool{
		pg:       pg,
		vault:    v,
		entries:  []ProxyPoolEntry{},
		settings: defaultProxyPoolSettings(),
		switches: []ProxySwitchRecord{},
		now:      time.Now,
	}
	if err := p.load(); err != nil {
		log.Printf("[proxy-pool] 加载持久化配置失败，使用默认值: %v", err)
	}
	p.lastRotateAt = p.now()
	p.lastProbeAt = p.now()
	return p
}

func (p *proxyPool) load() error {
	if p.pg == nil {
		return nil
	}
	var firstErr error
	if raw, ok, err := p.pg.GetSetting(settingProxyPoolEntries); err != nil {
		firstErr = err
	} else if ok && strings.TrimSpace(raw) != "" {
		var entries []ProxyPoolEntry
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			firstErr = fmt.Errorf("解析 %s: %w", settingProxyPoolEntries, err)
		} else {
			legacyPlaintext := false
			valid := make([]ProxyPoolEntry, 0, len(entries))
			for _, entry := range entries {
				if entry.Health == "" {
					entry.Health = ProxyHealthUnknown
				}
				if entry.URLSealed != "" {
					plain, derr := p.openProxyURL(entry.URLSealed)
					if derr != nil {
						if firstErr == nil {
							firstErr = fmt.Errorf("解密代理条目 #%d 失败: %w", entry.ID, derr)
						}
						continue
					}
					entry.URL = plain
					entry.URLSealed = ""
				} else if strings.TrimSpace(entry.URL) != "" {
					legacyPlaintext = true
				}
				if strings.TrimSpace(entry.URL) == "" {
					continue
				}
				valid = append(valid, entry)
			}
			p.entries = valid
			if legacyPlaintext {
				if err := p.saveEntriesLocked(); err != nil {
					if firstErr == nil {
						firstErr = fmt.Errorf("迁移代理池明文凭据失败: %w", err)
					}
				}
			}
		}
	}
	if raw, ok, err := p.pg.GetSetting(settingProxyPoolSettings); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else if ok && strings.TrimSpace(raw) != "" {
		saved := defaultProxyPoolSettings()
		if err := json.Unmarshal([]byte(raw), &saved); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("解析 %s: %w", settingProxyPoolSettings, err)
			}
		} else {
			p.settings = normalizeLoadedProxySettings(saved)
		}
	}
	if raw, ok, err := p.pg.GetSetting(settingProxyPoolActiveID); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else if ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && n > 0 {
			p.activeID = n
		}
	}
	if raw, ok, err := p.pg.GetSetting(settingProxyPoolSwitches); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else if ok && strings.TrimSpace(raw) != "" {
		var sw []ProxySwitchRecord
		if err := json.Unmarshal([]byte(raw), &sw); err == nil {
			p.switches = sw
		}
	}
	// Drop a stale active id whose entry was removed or is disabled.
	if p.activeID != 0 {
		found := false
		for _, e := range p.entries {
			if e.ID == p.activeID && e.Enabled {
				found = true
				break
			}
		}
		if !found {
			p.activeID = 0
		}
	}
	if p.entries == nil {
		p.entries = []ProxyPoolEntry{}
	}
	if p.switches == nil {
		p.switches = []ProxySwitchRecord{}
	}
	return firstErr
}

func normalizeLoadedProxySettings(s ProxyPoolSettings) ProxyPoolSettings {
	d := defaultProxyPoolSettings()
	if s.RotateIntervalSeconds <= 0 {
		s.RotateIntervalSeconds = d.RotateIntervalSeconds
	}
	if s.RotateStrategy != ProxyRotateSequential && s.RotateStrategy != ProxyRotateRandom {
		s.RotateStrategy = d.RotateStrategy
	}
	if s.HealthFailThreshold <= 0 {
		s.HealthFailThreshold = d.HealthFailThreshold
	}
	if s.HealthCooldownSeconds <= 0 {
		s.HealthCooldownSeconds = d.HealthCooldownSeconds
	}
	if s.HealthCheckIntervalSeconds <= 0 {
		s.HealthCheckIntervalSeconds = d.HealthCheckIntervalSeconds
	}
	return s
}

func (p *proxyPool) saveEntriesLocked() error {
	if p.pg == nil {
		return nil
	}
	if p.vault == nil {
		return errors.New("代理池凭据加密器未初始化")
	}
	stored := make([]ProxyPoolEntry, len(p.entries))
	for i, entry := range p.entries {
		sealed, err := p.sealProxyURL(entry.URL)
		if err != nil {
			return err
		}
		entry.URL = ""
		entry.URLSealed = sealed
		stored[i] = entry
	}
	b, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	return p.pg.SetSetting(settingProxyPoolEntries, string(b))
}

func (p *proxyPool) sealProxyURL(raw string) (string, error) {
	if p.vault == nil {
		return "", errors.New("代理池凭据加密器未初始化")
	}
	ciphertext, _, _, err := p.vault.Encrypt(0, []byte(raw))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func (p *proxyPool) openProxyURL(sealed string) (string, error) {
	if p.vault == nil {
		return "", errors.New("代理池凭据加密器未初始化")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sealed))
	if err != nil {
		return "", err
	}
	plain, err := p.vault.Decrypt(0, ciphertext)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (p *proxyPool) saveSettingsLocked() error {
	if p.pg == nil {
		return nil
	}
	b, err := json.Marshal(p.settings)
	if err != nil {
		return err
	}
	return p.pg.SetSetting(settingProxyPoolSettings, string(b))
}

func (p *proxyPool) saveActiveLocked() error {
	if p.pg == nil {
		return nil
	}
	return p.pg.SetSetting(settingProxyPoolActiveID, strconv.FormatInt(p.activeID, 10))
}

func (p *proxyPool) saveSwitchesLocked() error {
	if p.pg == nil {
		return nil
	}
	if len(p.switches) > proxyPoolMaxSwitches {
		p.switches = append([]ProxySwitchRecord(nil), p.switches[len(p.switches)-proxyPoolMaxSwitches:]...)
	}
	b, err := json.Marshal(p.switches)
	if err != nil {
		return err
	}
	return p.pg.SetSetting(settingProxyPoolSwitches, string(b))
}

func (p *proxyPool) appendSwitchLocked(rec ProxySwitchRecord) {
	p.switches = append(p.switches, rec)
	if len(p.switches) > proxyPoolMaxSwitches {
		p.switches = append([]ProxySwitchRecord(nil), p.switches[len(p.switches)-proxyPoolMaxSwitches:]...)
	}
	if err := p.saveSwitchesLocked(); err != nil {
		log.Printf("[proxy-pool] 保存切换记录失败: %v", err)
	}
}

func (e ProxyPoolEntry) view() ProxyPoolEntryView {
	return ProxyPoolEntryView{
		ID:                  e.ID,
		Name:                e.Name,
		URL:                 MaskProxyURL(e.URL),
		Enabled:             e.Enabled,
		Health:              e.Health,
		LastCheckedAt:       e.LastCheckedAt,
		LatencyMs:           e.LatencyMs,
		ExitIP:              e.ExitIP,
		ConsecutiveFailures: e.ConsecutiveFailures,
		LastError:           e.LastError,
		CooldownUntil:       e.CooldownUntil,
		CreatedAt:           e.CreatedAt,
		UpdatedAt:           e.UpdatedAt,
	}
}

// MaskProxyURL hides credentials in a proxy URL so it can be shown in logs and API responses.
func MaskProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "[invalid proxy]"
	}
	if u.User != nil {
		user := u.User.Username()
		_, hasPass := u.User.Password()
		u.User = nil
		base := u.String()
		prefix := u.Scheme + "://"
		auth := "***"
		if user != "" {
			encodedUser := url.User(user).String()
			if hasPass {
				auth = encodedUser + ":***"
			}
		}
		if strings.HasPrefix(base, prefix) {
			return prefix + auth + "@" + strings.TrimPrefix(base, prefix)
		}
	}
	return u.String()
}

// ValidateProbeURL checks that a probe target is an absolute http(s) URL.
func ValidateProbeURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: 未配置探测地址", errProxyPoolInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: 探测地址无法解析", errProxyPoolInvalid)
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("%w: 探测地址只支持 http 或 https", errProxyPoolInvalid)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%w: 探测地址缺少主机", errProxyPoolInvalid)
	}
	return u, nil
}

// sanitizeProxyError removes the proxy credentials and raw URL from an error string.
func sanitizeProxyError(err error, raws ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, raw := range raws {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		msg = strings.ReplaceAll(msg, raw, MaskProxyURL(raw))
		if u, perr := url.Parse(raw); perr == nil && u.User != nil {
			msg = strings.ReplaceAll(msg, u.User.String(), "***")
		}
	}
	if u, err := url.Parse(msg); err == nil && u.User != nil {
		msg = strings.ReplaceAll(msg, u.User.String(), "***")
	}
	return msg
}

func validateProxyEntryURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: 代理地址不能为空", errProxyPoolInvalid)
	}
	if _, err := traffic.ValidateProxyURL(raw); err != nil {
		return "", fmt.Errorf("%w: %s", errProxyPoolInvalid, sanitizeProxyError(err, raw))
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%w: 代理地址缺少主机", errProxyPoolInvalid)
	}
	return raw, nil
}

// probeProxy performs one HTTP GET through rawProxy to probeURL with a 10s timeout.
func probeProxy(ctx context.Context, rawProxy, probeURL string) (latencyMs int64, exitIP string, probeErr error) {
	proxyURL, err := traffic.ValidateProxyURL(rawProxy)
	if err != nil {
		return 0, "", errors.New(sanitizeProxyError(err, rawProxy))
	}
	target, err := ValidateProbeURL(probeURL)
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DisableKeepAlives:     true,
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return 0, "", errors.New(sanitizeProxyError(err, rawProxy, probeURL))
	}
	start := time.Now()
	resp, err := client.Do(req)
	latencyMs = time.Since(start).Milliseconds()
	if err != nil {
		return latencyMs, "", errors.New(sanitizeProxyError(err, rawProxy, probeURL))
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return latencyMs, "", errors.New(sanitizeProxyError(readErr, rawProxy, probeURL))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return latencyMs, "", fmt.Errorf("探测目标返回 HTTP %d", resp.StatusCode)
	}
	return latencyMs, extractExitIP(body), nil
}

func extractExitIP(body []byte) string {
	text := strings.TrimSpace(string(body))
	if ip := net.ParseIP(text); ip != nil {
		return ip.String()
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return ""
	}
	for _, key := range []string{"ip", "query", "origin"} {
		v, ok := obj[key]
		if !ok {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			return ip.String()
		}
		// Some echo services return "1.2.3.4, 5.6.7.8" for origin.
		first := strings.TrimSpace(strings.Split(s, ",")[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip.String()
		}
		return first
	}
	return ""
}

func (p *proxyPool) findEntryLocked(id int64) (int, *ProxyPoolEntry) {
	for i := range p.entries {
		if p.entries[i].ID == id {
			return i, &p.entries[i]
		}
	}
	return -1, nil
}

func (p *proxyPool) nextIDLocked() int64 {
	var maxID int64
	for _, e := range p.entries {
		if e.ID > maxID {
			maxID = e.ID
		}
	}
	return maxID + 1
}

func (p *proxyPool) addEntry(name, raw string, enabled bool) (ProxyPoolEntry, error) {
	now := p.now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	id := p.nextIDLocked()
	name = strings.TrimSpace(name)
	if name == "" {
		name = fmt.Sprintf("代理 %d", id)
	}
	e := ProxyPoolEntry{
		ID:        id,
		Name:      name,
		URL:       raw,
		Enabled:   enabled,
		Health:    ProxyHealthUnknown,
		CreatedAt: now,
		UpdatedAt: now,
	}
	p.entries = append(p.entries, e)
	if err := p.saveEntriesLocked(); err != nil {
		p.entries = p.entries[:len(p.entries)-1]
		return ProxyPoolEntry{}, err
	}
	return e, nil
}

type proxyPoolMutation struct {
	Entry         ProxyPoolEntry
	PrevActive    ProxyPoolEntry
	HadPrevActive bool
	Replacement   *ProxyPoolEntry
	ActiveChanged bool
}

func (p *proxyPool) updateEntry(id int64, name *string, rawURL *string, enabled *bool) (proxyPoolMutation, error) {
	now := p.now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	idx, entry := p.findEntryLocked(id)
	if entry == nil {
		return proxyPoolMutation{}, errProxyPoolNotFound
	}
	old := *entry
	oldActive := p.activeID == id
	if name != nil {
		n := strings.TrimSpace(*name)
		if n == "" {
			n = fmt.Sprintf("代理 %d", id)
		}
		entry.Name = n
	}
	urlChanged := false
	if rawURL != nil {
		if *rawURL != entry.URL {
			entry.URL = *rawURL
			urlChanged = true
		}
	}
	if enabled != nil {
		entry.Enabled = *enabled
	}
	if urlChanged {
		entry.Health = ProxyHealthUnknown
		entry.LastCheckedAt = 0
		entry.LatencyMs = 0
		entry.ExitIP = ""
		entry.ConsecutiveFailures = 0
		entry.LastError = ""
		entry.CooldownUntil = 0
	}
	entry.UpdatedAt = now
	p.entries[idx] = *entry

	oldActiveID := p.activeID
	var replacement *ProxyPoolEntry
	activeChanged := false
	if oldActive && !entry.Enabled {
		cand := p.selectCandidateLocked(id, p.settings.RotateStrategy)
		if cand != nil {
			replacement = cand
			p.activeID = cand.ID
		} else {
			p.activeID = 0
		}
		activeChanged = true
	}
	if err := p.saveEntriesLocked(); err != nil {
		p.entries[idx] = old
		p.activeID = oldActiveID
		return proxyPoolMutation{}, err
	}
	if activeChanged {
		if err := p.saveActiveLocked(); err != nil {
			p.entries[idx] = old
			p.activeID = oldActiveID
			_ = p.saveEntriesLocked()
			return proxyPoolMutation{}, err
		}
	}
	return proxyPoolMutation{
		Entry:         *entry,
		PrevActive:    old,
		HadPrevActive: oldActive,
		Replacement:   replacement,
		ActiveChanged: activeChanged,
	}, nil
}

func (p *proxyPool) deleteEntry(id int64) (proxyPoolMutation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	idx, entry := p.findEntryLocked(id)
	if entry == nil {
		return proxyPoolMutation{}, errProxyPoolNotFound
	}
	removed := *entry
	wasActive := p.activeID == id
	oldActiveID := p.activeID
	p.entries = append(p.entries[:idx], p.entries[idx+1:]...)
	var replacement *ProxyPoolEntry
	if wasActive {
		cand := p.selectCandidateLocked(id, p.settings.RotateStrategy)
		if cand != nil {
			replacement = cand
			p.activeID = cand.ID
		} else {
			p.activeID = 0
		}
	}
	if err := p.saveEntriesLocked(); err != nil {
		p.entries = append(p.entries[:idx], append([]ProxyPoolEntry{removed}, p.entries[idx:]...)...)
		p.activeID = oldActiveID
		return proxyPoolMutation{}, err
	}
	if wasActive {
		if err := p.saveActiveLocked(); err != nil {
			p.entries = append(p.entries[:idx], append([]ProxyPoolEntry{removed}, p.entries[idx:]...)...)
			p.activeID = oldActiveID
			_ = p.saveEntriesLocked()
			return proxyPoolMutation{}, err
		}
	}
	return proxyPoolMutation{
		Entry:         removed,
		PrevActive:    removed,
		HadPrevActive: wasActive,
		Replacement:   replacement,
		ActiveChanged: wasActive,
	}, nil
}

func (p *proxyPool) activateEntry(id int64) (ProxyPoolEntry, ProxyPoolEntry, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	idx, entry := p.findEntryLocked(id)
	if entry == nil {
		return ProxyPoolEntry{}, ProxyPoolEntry{}, false, errProxyPoolNotFound
	}
	if !entry.Enabled {
		return ProxyPoolEntry{}, ProxyPoolEntry{}, false, fmt.Errorf("%w: 条目已禁用，请先启用", errProxyPoolInvalid)
	}
	var prev ProxyPoolEntry
	hadPrev := false
	if p.activeID != 0 && p.activeID != id {
		if _, old := p.findEntryLocked(p.activeID); old != nil {
			prev = *old
			hadPrev = true
		}
	}
	oldActive := p.activeID
	p.activeID = id
	if err := p.saveActiveLocked(); err != nil {
		p.activeID = oldActive
		return ProxyPoolEntry{}, ProxyPoolEntry{}, false, err
	}
	p.lastRotateAt = p.now()
	e := p.entries[idx]
	return e, prev, hadPrev, nil
}

// selectCandidateLocked picks the next enabled healthy entry other than excludeID.
func (p *proxyPool) selectCandidateLocked(excludeID int64, strategy string) *ProxyPoolEntry {
	usable := func(e ProxyPoolEntry) bool {
		return e.Enabled && e.ID != excludeID && e.Health == ProxyHealthHealthy
	}
	if strategy == ProxyRotateRandom {
		cands := make([]ProxyPoolEntry, 0, len(p.entries))
		for _, e := range p.entries {
			if usable(e) {
				cands = append(cands, e)
			}
		}
		if len(cands) == 0 {
			return nil
		}
		c := cands[rand.IntN(len(cands))]
		return &c
	}
	start := 0
	if excludeID != 0 {
		for i, e := range p.entries {
			if e.ID == excludeID {
				start = i + 1
				break
			}
		}
	}
	for i := 0; i < len(p.entries); i++ {
		e := p.entries[(start+i)%len(p.entries)]
		if usable(e) {
			c := e
			return &c
		}
	}
	return nil
}

func (p *proxyPool) activeEntryLocked() *ProxyPoolEntry {
	if p.activeID == 0 {
		return nil
	}
	_, e := p.findEntryLocked(p.activeID)
	if e == nil || !e.Enabled {
		return nil
	}
	return e
}

func (p *proxyPool) activeRawURL() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.activeEntryLocked(); e != nil {
		return e.URL
	}
	return ""
}

func (p *proxyPool) snapshot() (entries []ProxyPoolEntry, settings ProxyPoolSettings, activeID int64, switches []ProxySwitchRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entries = append([]ProxyPoolEntry(nil), p.entries...)
	settings = p.settings
	if p.activeEntryLocked() == nil {
		activeID = 0
	} else {
		activeID = p.activeID
	}
	switches = append([]ProxySwitchRecord(nil), p.switches...)
	if switches == nil {
		switches = []ProxySwitchRecord{}
	}
	return
}

func (p *proxyPool) updateSettings(patch ProxyPoolSettingsPatch) (ProxyPoolSettings, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.settings
	if patch.ProbeURL != nil {
		v := strings.TrimSpace(*patch.ProbeURL)
		if v != "" {
			if _, err := ValidateProbeURL(v); err != nil {
				return ProxyPoolSettings{}, err
			}
		}
		if len(v) > 2048 {
			return ProxyPoolSettings{}, fmt.Errorf("%w: 探测地址过长", errProxyPoolInvalid)
		}
		next.ProbeURL = v
	}
	if patch.RotateTimedEnabled != nil {
		next.RotateTimedEnabled = *patch.RotateTimedEnabled
	}
	if patch.RotateIntervalSeconds != nil {
		if *patch.RotateIntervalSeconds < 1 || *patch.RotateIntervalSeconds > 86400 {
			return ProxyPoolSettings{}, fmt.Errorf("%w: 轮换间隔需在 1-86400 秒之间", errProxyPoolInvalid)
		}
		next.RotateIntervalSeconds = *patch.RotateIntervalSeconds
	}
	if patch.RotateOnFailure != nil {
		next.RotateOnFailure = *patch.RotateOnFailure
	}
	if patch.RotateStrategy != nil {
		v := strings.TrimSpace(*patch.RotateStrategy)
		if v != ProxyRotateSequential && v != ProxyRotateRandom {
			return ProxyPoolSettings{}, fmt.Errorf("%w: 轮换策略只能是 sequential 或 random", errProxyPoolInvalid)
		}
		next.RotateStrategy = v
	}
	if patch.HealthFailThreshold != nil {
		if *patch.HealthFailThreshold < 1 || *patch.HealthFailThreshold > 100 {
			return ProxyPoolSettings{}, fmt.Errorf("%w: 失败阈值需在 1-100 之间", errProxyPoolInvalid)
		}
		next.HealthFailThreshold = *patch.HealthFailThreshold
	}
	if patch.HealthCooldownSeconds != nil {
		if *patch.HealthCooldownSeconds < 1 || *patch.HealthCooldownSeconds > 86400 {
			return ProxyPoolSettings{}, fmt.Errorf("%w: 冷却时间需在 1-86400 秒之间", errProxyPoolInvalid)
		}
		next.HealthCooldownSeconds = *patch.HealthCooldownSeconds
	}
	if patch.HealthCheckIntervalSeconds != nil {
		if *patch.HealthCheckIntervalSeconds < 1 || *patch.HealthCheckIntervalSeconds > 86400 {
			return ProxyPoolSettings{}, fmt.Errorf("%w: 健康检查间隔需在 1-86400 秒之间", errProxyPoolInvalid)
		}
		next.HealthCheckIntervalSeconds = *patch.HealthCheckIntervalSeconds
	}
	old := p.settings
	p.settings = next
	if err := p.saveSettingsLocked(); err != nil {
		p.settings = old
		return ProxyPoolSettings{}, err
	}
	return next, nil
}

func (p *proxyPool) probeURL(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		v := strings.TrimSpace(override)
		if _, err := ValidateProbeURL(v); err != nil {
			return "", err
		}
		return v, nil
	}
	p.mu.Lock()
	v := p.settings.ProbeURL
	p.mu.Unlock()
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("%w: 未配置探测地址，请在代理池设置中填写或本次测试时提供", errProxyPoolInvalid)
	}
	if _, err := ValidateProbeURL(v); err != nil {
		return "", err
	}
	return v, nil
}

// applyProbeResult updates one entry in place with the probe outcome.
func applyProbeResult(entry *ProxyPoolEntry, latencyMs int64, exitIP string, probeErr error, settings ProxyPoolSettings, now time.Time) {
	entry.LastCheckedAt = now.Unix()
	entry.UpdatedAt = now.Unix()
	entry.LatencyMs = latencyMs
	if probeErr == nil {
		entry.Health = ProxyHealthHealthy
		entry.ConsecutiveFailures = 0
		entry.LastError = ""
		entry.ExitIP = exitIP
		entry.CooldownUntil = 0
		return
	}
	entry.ExitIP = ""
	entry.LastError = sanitizeProxyError(probeErr)
	entry.ConsecutiveFailures++
	if entry.ConsecutiveFailures >= settings.HealthFailThreshold {
		entry.Health = ProxyHealthCooling
		entry.CooldownUntil = now.Add(time.Duration(settings.HealthCooldownSeconds) * time.Second).Unix()
	} else if entry.Health == "" {
		entry.Health = ProxyHealthUnknown
	}
}

func (m *Manager) proxyPoolFallback() string {
	if m.pg == nil {
		return ""
	}
	v, _, err := m.pg.GetSetting(settingGlobalProxy)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// resolveEffectiveProxy returns the active pool entry when present, otherwise the
// configured global_proxy fallback (empty = direct).
func (m *Manager) resolveEffectiveProxy() string {
	if m.proxyPool != nil {
		if raw := m.proxyPool.activeRawURL(); raw != "" {
			return raw
		}
	}
	return m.proxyPoolFallback()
}

// applyEffectiveProxy pushes the resolved upstream to traffic and keeps browser MCP
// in sync. Callers must rebuild agents after this when capture-off env changed.
func (m *Manager) applyEffectiveProxy() error {
	effective := m.resolveEffectiveProxy()
	m.mu.Lock()
	prev := m.globalProxy
	m.globalProxy = effective
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(effective); err != nil {
			m.mu.Lock()
			m.globalProxy = prev
			m.mu.Unlock()
			return err
		}
	}
	m.syncBrowserMCPProxy()
	return nil
}

func (m *Manager) recordProxySwitch(fromID int64, fromName string, to *ProxyPoolEntry, fallback string, reason, detail string) {
	now := time.Now().Unix()
	if m.proxyPool != nil {
		now = m.proxyPool.now().Unix()
	}
	rec := ProxySwitchRecord{
		At:       now,
		Reason:   reason,
		FromID:   fromID,
		FromName: fromName,
		Detail:   detail,
	}
	if to != nil {
		rec.ToID = to.ID
		rec.ToName = to.Name
		rec.ToURL = MaskProxyURL(to.URL)
	} else if fallback != "" {
		rec.ToURL = MaskProxyURL(fallback)
	}
	if m.proxyPool != nil {
		m.proxyPool.mu.Lock()
		m.proxyPool.appendSwitchLocked(rec)
		m.proxyPool.mu.Unlock()
	}
}

func (m *Manager) ProxyPoolPayload() ProxyPoolPayload {
	entries, settings, activeID, switches := ProxyPoolSnapshot(m)
	out := ProxyPoolPayload{
		Entries:        make([]ProxyPoolEntryView, 0, len(entries)),
		ActiveID:       activeID,
		Settings:       settings,
		Switches:       switches,
		EffectiveProxy: MaskProxyURL(m.resolveEffectiveProxy()),
		FallbackProxy:  MaskProxyURL(m.proxyPoolFallback()),
		GlobalProxy:    MaskProxyURL(m.proxyPoolFallback()),
		Status:         "ok",
	}
	for _, e := range entries {
		if e.Enabled && e.Health == ProxyHealthHealthy {
			out.AvailableCount++
		}
		out.Entries = append(out.Entries, e.view())
	}
	enabledCount := 0
	for _, e := range entries {
		if e.Enabled {
			enabledCount++
		}
	}
	switch {
	case enabledCount == 0:
		out.Status = "no_entries"
	case out.AvailableCount == 0:
		out.Status = "degraded"
	default:
		out.Status = "ok"
	}
	if out.Switches == nil {
		out.Switches = []ProxySwitchRecord{}
	}
	if m.pg != nil {
		if raw, ok, err := m.pg.GetSetting(settingProxyPoolPausedTask); err == nil && ok && strings.TrimSpace(raw) != "" {
			var ids []string
			if json.Unmarshal([]byte(raw), &ids) == nil {
				sort.Strings(ids)
				out.PausedTaskIDs = ids
			}
		}
	}
	if out.PausedTaskIDs == nil {
		out.PausedTaskIDs = []string{}
	}
	return out
}

func ProxyPoolSnapshot(m *Manager) (entries []ProxyPoolEntry, settings ProxyPoolSettings, activeID int64, switches []ProxySwitchRecord) {
	if m == nil || m.proxyPool == nil {
		return []ProxyPoolEntry{}, defaultProxyPoolSettings(), 0, []ProxySwitchRecord{}
	}
	return m.proxyPool.snapshot()
}

func (m *Manager) ProxyPoolAddEntry(input ProxyPoolEntryInput) (ProxyPoolEntryView, error) {
	if m == nil || m.proxyPool == nil {
		return ProxyPoolEntryView{}, errors.New("proxy pool unavailable")
	}
	raw, err := validateProxyEntryURL(input.URL)
	if err != nil {
		return ProxyPoolEntryView{}, err
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	e, err := m.proxyPool.addEntry(input.Name, raw, enabled)
	if err != nil {
		return ProxyPoolEntryView{}, err
	}
	return e.view(), nil
}

func (m *Manager) ProxyPoolAddEntries(inputs []ProxyPoolEntryInput) []ProxyPoolImportResult {
	results := make([]ProxyPoolImportResult, 0, len(inputs))
	for i, in := range inputs {
		res := ProxyPoolImportResult{Index: i, Name: in.Name}
		view, err := m.ProxyPoolAddEntry(in)
		if err != nil {
			res.Error = err.Error()
		} else {
			res.OK = true
			res.ID = view.ID
			if res.Name == "" {
				res.Name = view.Name
			}
		}
		results = append(results, res)
	}
	return results
}

func (m *Manager) ProxyPoolUpdateEntry(id int64, name *string, rawURL *string, enabled *bool) (ProxyPoolEntryView, error) {
	if m == nil || m.proxyPool == nil {
		return ProxyPoolEntryView{}, errors.New("proxy pool unavailable")
	}
	if name == nil && rawURL == nil && enabled == nil {
		return ProxyPoolEntryView{}, fmt.Errorf("%w: 没有可更新的字段", errProxyPoolInvalid)
	}
	var normalizedURL *string
	if rawURL != nil {
		v, err := validateProxyEntryURL(*rawURL)
		if err != nil {
			return ProxyPoolEntryView{}, err
		}
		normalizedURL = &v
	}
	mut, err := m.proxyPool.updateEntry(id, name, normalizedURL, enabled)
	if err != nil {
		return ProxyPoolEntryView{}, err
	}
	if mut.ActiveChanged {
		if err := m.applyEffectiveProxy(); err != nil {
			return ProxyPoolEntryView{}, err
		}
		fallback := m.proxyPoolFallback()
		if mut.Replacement != nil {
			m.recordProxySwitch(mut.Entry.ID, mut.Entry.Name, mut.Replacement, fallback, "disabled", "激活条目已禁用，切换到下一个可用条目")
		} else {
			m.recordProxySwitch(mut.Entry.ID, mut.Entry.Name, nil, fallback, "fallback", "激活条目已禁用，回退到全局代理")
		}
	} else if mut.HadPrevActive && mut.Entry.URL != mut.PrevActive.URL {
		if err := m.applyEffectiveProxy(); err != nil {
			return ProxyPoolEntryView{}, err
		}
		m.recordProxySwitch(mut.Entry.ID, mut.Entry.Name, &mut.Entry, "", "updated", "激活条目地址已更新")
	}
	return mut.Entry.view(), nil
}

func (m *Manager) ProxyPoolDeleteEntry(id int64) error {
	if m == nil || m.proxyPool == nil {
		return errors.New("proxy pool unavailable")
	}
	mut, err := m.proxyPool.deleteEntry(id)
	if err != nil {
		return err
	}
	if mut.ActiveChanged {
		if err := m.applyEffectiveProxy(); err != nil {
			return err
		}
		fallback := m.proxyPoolFallback()
		if mut.Replacement != nil {
			m.recordProxySwitch(mut.Entry.ID, mut.Entry.Name, mut.Replacement, fallback, "delete", "激活条目已删除，切换到下一个可用条目")
		} else {
			m.recordProxySwitch(mut.Entry.ID, mut.Entry.Name, nil, fallback, "fallback", "激活条目已删除，回退到全局代理")
		}
	}
	return nil
}

func (m *Manager) ProxyPoolActivateEntry(id int64, reason string) (ProxyPoolEntryView, error) {
	if m == nil || m.proxyPool == nil {
		return ProxyPoolEntryView{}, errors.New("proxy pool unavailable")
	}
	e, prev, hadPrev, err := m.proxyPool.activateEntry(id)
	if err != nil {
		return ProxyPoolEntryView{}, err
	}
	if err := m.applyEffectiveProxy(); err != nil {
		return ProxyPoolEntryView{}, err
	}
	if reason == "" {
		reason = "manual"
	}
	detail := "手动切换"
	switch reason {
	case "timed":
		detail = "按计划定时轮换"
	case "failure":
		detail = "当前代理故障，自动轮换"
	}
	if e.Health == ProxyHealthCooling {
		detail = "手动切换到不健康条目"
		log.Printf("[proxy-pool] 条目 #%d 处于 %s，已按操作者请求激活", e.ID, e.Health)
	}
	m.recordProxySwitch(func() int64 {
		if hadPrev {
			return prev.ID
		}
		return 0
	}(), func() string {
		if hadPrev {
			return prev.Name
		}
		return ""
	}(), &e, m.proxyPoolFallback(), reason, detail)
	return e.view(), nil
}

func (m *Manager) ProxyPoolUpdateSettings(patch ProxyPoolSettingsPatch) (ProxyPoolSettings, error) {
	if m == nil || m.proxyPool == nil {
		return ProxyPoolSettings{}, errors.New("proxy pool unavailable")
	}
	return m.proxyPool.updateSettings(patch)
}

func (m *Manager) ProxyPoolTestEntry(ctx context.Context, id int64, probeOverride string) (ProxyPoolTestResult, error) {
	if m == nil || m.proxyPool == nil {
		return ProxyPoolTestResult{}, errors.New("proxy pool unavailable")
	}
	probeURL, err := m.proxyPool.probeURL(probeOverride)
	if err != nil {
		return ProxyPoolTestResult{}, err
	}
	m.proxyPool.mu.Lock()
	_, entry := m.proxyPool.findEntryLocked(id)
	if entry == nil {
		m.proxyPool.mu.Unlock()
		return ProxyPoolTestResult{}, errProxyPoolNotFound
	}
	raw := entry.URL
	settings := m.proxyPool.settings
	m.proxyPool.mu.Unlock()

	latency, exitIP, probeErr := probeProxy(ctx, raw, probeURL)
	now := m.proxyPool.now()
	res := ProxyPoolTestResult{OK: probeErr == nil, LatencyMs: latency, ExitIP: exitIP}
	if probeErr != nil {
		res.Error = sanitizeProxyError(probeErr, raw)
	}
	m.proxyPool.mu.Lock()
	_, current := m.proxyPool.findEntryLocked(id)
	if current != nil && current.URL == raw {
		applyProbeResult(current, latency, exitIP, probeErr, settings, now)
		if err := m.proxyPool.saveEntriesLocked(); err != nil {
			log.Printf("[proxy-pool] 保存探测结果失败: %v", err)
		}
		v := current.view()
		res.Entry = &v
		res.Health = current.Health
		if probeErr == nil {
			res.Error = ""
		}
	}
	m.proxyPool.mu.Unlock()
	return res, nil
}

func (m *Manager) ProxyPoolTestURL(ctx context.Context, rawURL, probeOverride string) (ProxyPoolTestResult, error) {
	raw, err := validateProxyEntryURL(rawURL)
	if err != nil {
		return ProxyPoolTestResult{}, err
	}
	if m == nil || m.proxyPool == nil {
		return ProxyPoolTestResult{}, errors.New("proxy pool unavailable")
	}
	probeURL, err := m.proxyPool.probeURL(probeOverride)
	if err != nil {
		return ProxyPoolTestResult{}, err
	}
	latency, exitIP, probeErr := probeProxy(ctx, raw, probeURL)
	res := ProxyPoolTestResult{OK: probeErr == nil, LatencyMs: latency, ExitIP: exitIP}
	if probeErr != nil {
		res.Error = sanitizeProxyError(probeErr, raw)
	}
	return res, nil
}

// ProxyPoolUnavailable reports whether the active upstream is cooling. A nil
// active entry means traffic uses the configured global_proxy fallback.
func (m *Manager) ProxyPoolUnavailable() bool {
	if m == nil || m.proxyPool == nil {
		return false
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	active := m.proxyPool.activeEntryLocked()
	return active != nil && active.Health == ProxyHealthCooling
}

// ProxyPoolActiveHealthy reports whether it is safe to resume tasks that were
// paused by the proxy pool: either an active entry is healthy or no pool entry
// is active and traffic uses the global_proxy fallback.
func (m *Manager) ProxyPoolActiveHealthy() bool {
	if m == nil || m.proxyPool == nil {
		return true
	}
	m.proxyPool.mu.Lock()
	defer m.proxyPool.mu.Unlock()
	active := m.proxyPool.activeEntryLocked()
	return active == nil || active.Health == ProxyHealthHealthy
}

// probeDueEnabledEntries probes enabled entries that are not cooling. It returns
// the number of probed entries. The caller must ensure probe_url is configured.
func (m *Manager) probeDueEnabledEntries(ctx context.Context) int {
	if m == nil || m.proxyPool == nil {
		return 0
	}
	p := m.proxyPool
	p.mu.Lock()
	probeURL := strings.TrimSpace(p.settings.ProbeURL)
	settings := p.settings
	now := p.now()
	var targets []struct {
		id  int64
		url string
	}
	if probeURL != "" {
		for _, e := range p.entries {
			if !e.Enabled {
				continue
			}
			if e.Health == ProxyHealthCooling && e.CooldownUntil > now.Unix() {
				continue
			}
			targets = append(targets, struct {
				id  int64
				url string
			}{id: e.ID, url: e.URL})
		}
	}
	p.mu.Unlock()
	if len(targets) == 0 {
		return 0
	}
	probed := 0
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		latency, exitIP, probeErr := probeProxy(ctx, t.url, probeURL)
		now = p.now()
		p.mu.Lock()
		_, current := p.findEntryLocked(t.id)
		if current != nil && current.URL == t.url {
			applyProbeResult(current, latency, exitIP, probeErr, settings, now)
			if err := p.saveEntriesLocked(); err != nil {
				log.Printf("[proxy-pool] 保存自动探测结果失败: %v", err)
			}
			probed++
		}
		p.mu.Unlock()
	}
	return probed
}

// maybeAutoRotate checks timed and on-failure rotation rules. It returns whether the
// active entry changed.
func (m *Manager) maybeAutoRotate() bool {
	if m == nil || m.proxyPool == nil {
		return false
	}
	p := m.proxyPool
	p.mu.Lock()
	now := p.now()
	settings := p.settings
	active := p.activeEntryLocked()
	shouldTimed := settings.RotateTimedEnabled && now.Sub(p.lastRotateAt) >= time.Duration(settings.RotateIntervalSeconds)*time.Second
	if shouldTimed {
		p.lastRotateAt = now
	}
	needFailure := settings.RotateOnFailure && active != nil && active.Health == ProxyHealthCooling
	if !shouldTimed && !needFailure {
		p.mu.Unlock()
		return false
	}
	var excludeID int64
	if active != nil {
		excludeID = active.ID
	}
	cand := p.selectCandidateLocked(excludeID, settings.RotateStrategy)
	p.mu.Unlock()
	if cand == nil {
		if needFailure {
			m.warnProxyPoolUnavailableOnce()
		}
		return false
	}
	reason := "timed"
	if needFailure {
		reason = "failure"
	}
	if _, err := m.ProxyPoolActivateEntry(cand.ID, reason); err != nil {
		log.Printf("[proxy-pool] 自动切换到条目 #%d 失败: %v", cand.ID, err)
		return false
	}
	log.Printf("[proxy-pool] 自动切换(%s)到条目 #%d (%s)", reason, cand.ID, cand.Name)
	return true
}

func (m *Manager) warnProxyPoolUnavailableOnce() {
	if m == nil || m.proxyPool == nil {
		return
	}
	p := m.proxyPool
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if now.Sub(p.lastWarnAt) < time.Minute {
		return
	}
	p.lastWarnAt = now
	log.Printf("[proxy-pool] 所有启用条目均不可用，保留条目等待冷却后重新探测")
}

// proxyPoolTick is the supervisor's unit of work; tests call it directly.
func (s *Server) proxyPoolTick(ctx context.Context) {
	if s == nil || s.m == nil || s.m.proxyPool == nil {
		return
	}
	p := s.m.proxyPool
	p.mu.Lock()
	settings := p.settings
	due := strings.TrimSpace(settings.ProbeURL) != "" &&
		p.now().Sub(p.lastProbeAt) >= time.Duration(settings.HealthCheckIntervalSeconds)*time.Second
	if due {
		p.lastProbeAt = p.now()
	}
	p.mu.Unlock()
	if due {
		s.m.probeDueEnabledEntries(ctx)
	}
	if s.m.maybeAutoRotate() {
		if err := s.rebuildAgentsAfterProxyChange(); err != nil {
			log.Printf("[proxy-pool] 自动轮换后重建 Agent 失败: %v", err)
		}
	}
	s.reconcileProxyPoolTasks()
}

func (s *Server) runProxyPoolSupervisor(ctx context.Context) {
	if s == nil || s.m == nil || s.m.proxyPool == nil {
		return
	}
	// Evaluate once shortly after startup so a restart with an unavailable active
	// entry pauses tasks and a restored healthy one clears stale flags promptly.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.proxyPoolTick(ctx)
		}
	}
}
