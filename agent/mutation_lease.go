package agent

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMutationLeaseTTL  = 900 * time.Second
	maxMutationLeaseTTL      = 24 * time.Hour
	defaultMutationLeaseWait = 120 * time.Second
	maxMutationLeaseWait     = 300 * time.Second
	mutationLeasePollEvery   = 250 * time.Millisecond
)

// MutationLeaseStatus is the public view of one per-task, per-host mutation lease.
type MutationLeaseStatus struct {
	Host                    string  `json:"host"`
	HolderIntentID          int64   `json:"holder_intent_id"`
	AcquiredAt              string  `json:"acquired_at"`
	AgeSeconds              float64 `json:"age_seconds"`
	LastHeartbeat           string  `json:"last_heartbeat"`
	LastHeartbeatAgeSeconds float64 `json:"last_heartbeat_age_seconds"`
	TTLSeconds              float64 `json:"ttl_seconds"`
	Stale                   bool    `json:"stale"`
}

// MutationLeaseConflictError reports a host already leased by another intent.
type MutationLeaseConflictError struct {
	Host           string
	HolderIntentID int64
	Age            time.Duration
	HeartbeatAge   time.Duration
	TTL            time.Duration
}

func (e *MutationLeaseConflictError) Error() string {
	return fmt.Sprintf(
		"主机 %s 存在修改租约冲突：持有者 Intent #%d，已持有 %d 秒，最近心跳 %d 秒前，TTL %d 秒。请先调用 lease_status 查看租约状态，或用 wait_for_lease 等待，或先做只读工作；若无法等待，请写回阻塞事实后结束本意图。",
		e.Host, e.HolderIntentID, durationSecondsCeil(e.Age), durationSecondsCeil(e.HeartbeatAge), durationSecondsCeil(e.TTL),
	)
}

// ErrMutationLeaseWaitTimeout matches MutationLeaseTimeoutError.
var ErrMutationLeaseWaitTimeout = errors.New("等待修改租约超时")

// MutationLeaseTimeoutError is returned by WaitForLease when maxWait elapses.
type MutationLeaseTimeoutError struct {
	Host           string
	IntentID       int64
	Waited         time.Duration
	HolderIntentID int64
	AcquiredAt     time.Time
	LastHeartbeat  time.Time
	TTL            time.Duration
}

func (e *MutationLeaseTimeoutError) Error() string {
	if e.HolderIntentID > 0 {
		return fmt.Sprintf("等待主机 %s 的修改租约超时（已等待 %d 秒）；当前持有者 Intent #%d，TTL %d 秒。可先做只读工作或稍后用 wait_for_lease 重试。",
			e.Host, durationSecondsCeil(e.Waited), e.HolderIntentID, durationSecondsCeil(e.TTL))
	}
	return fmt.Sprintf("等待主机 %s 的修改租约超时（已等待 %d 秒）", e.Host, durationSecondsCeil(e.Waited))
}

func (e *MutationLeaseTimeoutError) Unwrap() error { return ErrMutationLeaseWaitTimeout }

func durationSecondsCeil(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	secs := d / time.Second
	if d%time.Second != 0 {
		secs++
	}
	return int64(secs)
}

type mutationLeaseKey struct {
	taskID int64
	host   string
}

type mutationLeaseRecord struct {
	taskID        int64
	host          string
	holderIntent  int64
	acquiredAt    time.Time
	lastHeartbeat time.Time
}

// MutationLeaseManager keeps per-(task, host) mutation leases in memory.
type MutationLeaseManager struct {
	mu     sync.Mutex
	ttl    time.Duration
	now    func() time.Time
	leases map[mutationLeaseKey]*mutationLeaseRecord
}

func mutationLeaseTTLFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARTEX_STATEFUL_LEASE_TTL_S"))
	if raw == "" {
		return defaultMutationLeaseTTL
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 {
		return defaultMutationLeaseTTL
	}
	ttl := time.Duration(secs) * time.Second
	if ttl > maxMutationLeaseTTL {
		ttl = maxMutationLeaseTTL
	}
	return ttl
}

// NewMutationLeaseManager builds a manager using ARTEX_STATEFUL_LEASE_TTL_S
// (default 900s, capped at 24h; invalid values fall back to default).
func NewMutationLeaseManager() *MutationLeaseManager {
	return newMutationLeaseManager(mutationLeaseTTLFromEnv(), time.Now)
}

func newMutationLeaseManager(ttl time.Duration, now func() time.Time) *MutationLeaseManager {
	if ttl <= 0 {
		ttl = defaultMutationLeaseTTL
	}
	if ttl > maxMutationLeaseTTL {
		ttl = maxMutationLeaseTTL
	}
	if now == nil {
		now = time.Now
	}
	return &MutationLeaseManager{ttl: ttl, now: now, leases: map[mutationLeaseKey]*mutationLeaseRecord{}}
}

// TTL returns the effective lease TTL.
func (m *MutationLeaseManager) TTL() time.Duration {
	if m == nil {
		return defaultMutationLeaseTTL
	}
	return m.ttl
}

// NormalizeLeaseHost canonicalizes a host or URL to a comparable host name:
// URL hostname, host:port stripped, IPv6 compressed, lowercase, trailing dot
// removed. No DNS resolution is performed.
func NormalizeLeaseHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Hostname()
	} else if strings.HasPrefix(s, "//") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Hostname()
	} else {
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if i := strings.LastIndex(s, "@"); i >= 0 {
			s = s[i+1:]
		}
		if strings.HasPrefix(s, "[") {
			if i := strings.Index(s, "]"); i > 0 {
				s = s[1:i]
			} else {
				s = strings.Trim(s, "[]")
			}
		} else if ip := net.ParseIP(s); ip == nil {
			if h, _, err := net.SplitHostPort(s); err == nil {
				s = h
			} else if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[:i], ":") {
				s = s[:i]
			}
		}
	}
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, ".")
	s = strings.Trim(s, "[]")
	s = strings.ToLower(s)
	if ip := net.ParseIP(s); ip != nil {
		s = ip.String()
	}
	return s
}

func normalizeLeaseHosts(hosts []string) []string {
	seen := make(map[string]bool, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, raw := range hosts {
		h := NormalizeLeaseHost(raw)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Acquire acquires (or re-enters) the lease for one host and refreshes its
// heartbeat when the same intent already holds it.
func (m *MutationLeaseManager) Acquire(taskID int64, host string, intentID int64) (MutationLeaseStatus, error) {
	if m == nil {
		return MutationLeaseStatus{}, errors.New("修改租约管理器未初始化")
	}
	h := NormalizeLeaseHost(host)
	if h == "" {
		return MutationLeaseStatus{}, fmt.Errorf("无法识别目标主机 %q", host)
	}
	statuses, err := m.AcquireAll(taskID, []string{h}, intentID)
	if err != nil {
		return MutationLeaseStatus{}, err
	}
	return statuses[0], nil
}

// AcquireAll atomically acquires all hosts for the intent: either every host is
// available (or already held by this intent) or none are taken.
func (m *MutationLeaseManager) AcquireAll(taskID int64, hosts []string, intentID int64) ([]MutationLeaseStatus, error) {
	if m == nil {
		return nil, errors.New("修改租约管理器未初始化")
	}
	norm := normalizeLeaseHosts(hosts)
	if len(norm) == 0 {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, host := range norm {
		rec := m.leases[mutationLeaseKey{taskID: taskID, host: host}]
		if rec == nil || rec.holderIntent == intentID {
			continue
		}
		if now.Sub(rec.lastHeartbeat) > m.ttl {
			continue // stale: a new intent may take over
		}
		return nil, &MutationLeaseConflictError{
			Host:           host,
			HolderIntentID: rec.holderIntent,
			Age:            now.Sub(rec.acquiredAt),
			HeartbeatAge:   now.Sub(rec.lastHeartbeat),
			TTL:            m.ttl,
		}
	}
	out := make([]MutationLeaseStatus, 0, len(norm))
	for _, host := range norm {
		key := mutationLeaseKey{taskID: taskID, host: host}
		rec := m.leases[key]
		if rec == nil || rec.holderIntent != intentID {
			rec = &mutationLeaseRecord{
				taskID: taskID, host: host, holderIntent: intentID,
				acquiredAt: now, lastHeartbeat: now,
			}
			m.leases[key] = rec
		} else {
			rec.lastHeartbeat = now
		}
		out = append(out, m.statusOf(rec, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
}

// Heartbeat refreshes every lease currently held by intentID within taskID.
func (m *MutationLeaseManager) Heartbeat(taskID, intentID int64) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	n := 0
	for _, rec := range m.leases {
		if rec.taskID == taskID && rec.holderIntent == intentID {
			rec.lastHeartbeat = now
			n++
		}
	}
	return n
}

// ReleaseIntent releases every lease held by intentID within taskID.
func (m *MutationLeaseManager) ReleaseIntent(taskID, intentID int64) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for key, rec := range m.leases {
		if rec.taskID == taskID && rec.holderIntent == intentID {
			delete(m.leases, key)
			n++
		}
	}
	return n
}

// ReleaseTask releases every lease belonging to taskID.
func (m *MutationLeaseManager) ReleaseTask(taskID int64) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for key, rec := range m.leases {
		if rec.taskID == taskID {
			delete(m.leases, key)
			n++
		}
	}
	return n
}

// Status returns leases for taskID (optionally filtered by host), sorted by host.
// Stale leases are included with stale=true until reclaimed or released.
func (m *MutationLeaseManager) Status(taskID int64, hostFilter string) []MutationLeaseStatus {
	if m == nil {
		return []MutationLeaseStatus{}
	}
	filter := ""
	if strings.TrimSpace(hostFilter) != "" {
		filter = NormalizeLeaseHost(hostFilter)
		if filter == "" {
			return []MutationLeaseStatus{}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	out := make([]MutationLeaseStatus, 0, len(m.leases))
	for _, rec := range m.leases {
		if rec.taskID != taskID {
			continue
		}
		if filter != "" && rec.host != filter {
			continue
		}
		out = append(out, m.statusOf(rec, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func (m *MutationLeaseManager) statusOf(rec *mutationLeaseRecord, now time.Time) MutationLeaseStatus {
	age := now.Sub(rec.acquiredAt)
	if age < 0 {
		age = 0
	}
	hbAge := now.Sub(rec.lastHeartbeat)
	if hbAge < 0 {
		hbAge = 0
	}
	return MutationLeaseStatus{
		Host:                    rec.host,
		HolderIntentID:          rec.holderIntent,
		AcquiredAt:              rec.acquiredAt.UTC().Format(time.RFC3339),
		AgeSeconds:              roundSeconds(age),
		LastHeartbeat:           rec.lastHeartbeat.UTC().Format(time.RFC3339),
		LastHeartbeatAgeSeconds: roundSeconds(hbAge),
		TTLSeconds:              roundSeconds(m.ttl),
		Stale:                   hbAge > m.ttl,
	}
}

func roundSeconds(d time.Duration) float64 {
	return math.Round(d.Seconds()*1000) / 1000
}

// WaitForLease polls in memory until the host lease is acquired, ctx is
// cancelled, or maxWait elapses. It never blocks other managers or performs I/O.
func (m *MutationLeaseManager) WaitForLease(ctx context.Context, taskID int64, host string, intentID int64, maxWait time.Duration) (MutationLeaseStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if maxWait <= 0 {
		maxWait = defaultMutationLeaseWait
	}
	if maxWait > maxMutationLeaseWait {
		maxWait = maxMutationLeaseWait
	}
	normHost := NormalizeLeaseHost(host)
	if normHost == "" {
		return MutationLeaseStatus{}, fmt.Errorf("无法识别目标主机 %q", host)
	}
	start := time.Now()
	deadline := start.Add(maxWait)
	for {
		if err := ctx.Err(); err != nil {
			return MutationLeaseStatus{}, err
		}
		status, err := m.Acquire(taskID, normHost, intentID)
		if err == nil {
			return status, nil
		}
		var conflict *MutationLeaseConflictError
		if !errors.As(err, &conflict) {
			return MutationLeaseStatus{}, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return MutationLeaseStatus{}, m.timeoutError(taskID, normHost, intentID, time.Since(start))
		}
		wait := mutationLeasePollEvery
		if remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return MutationLeaseStatus{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func (m *MutationLeaseManager) timeoutError(taskID int64, host string, intentID int64, waited time.Duration) *MutationLeaseTimeoutError {
	err := &MutationLeaseTimeoutError{Host: host, IntentID: intentID, Waited: waited, TTL: m.ttl}
	statuses := m.Status(taskID, host)
	if len(statuses) > 0 {
		st := statuses[0]
		err.HolderIntentID = st.HolderIntentID
		err.AcquiredAt, _ = time.Parse(time.RFC3339, st.AcquiredAt)
		err.LastHeartbeat, _ = time.Parse(time.RFC3339, st.LastHeartbeat)
	}
	return err
}
