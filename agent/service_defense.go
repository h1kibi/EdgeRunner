package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ServiceDefensePolicy controls preflight freshness and request pacing. Zero
// fields fall back to the defaults below.
type ServiceDefensePolicy struct {
	RequestInterval time.Duration
	PreflightTTL    time.Duration
}

const (
	defaultDefenseRequestInterval = time.Second
	defaultDefensePreflightTTL    = time.Hour
	defenseWafw00fTimeout         = 20 * time.Second
	defenseProbeTimeout           = 8
)

// DefaultServiceDefensePolicy is the behavior for callers that do not supply a
// task/operator policy: 1 second between requests to a detected WAF, and a
// one-hour preflight cache.
func DefaultServiceDefensePolicy() ServiceDefensePolicy {
	return ServiceDefensePolicy{RequestInterval: defaultDefenseRequestInterval, PreflightTTL: defaultDefensePreflightTTL}
}

// ServiceDefenseStore is the persistence slice the tracker needs. *db.DB
// implements it; tests use an in-memory implementation.
type ServiceDefenseStore interface {
	GetServiceDefense(taskID int64, target string) (*db.ServiceDefense, error)
	UpsertServiceDefense(update db.ServiceDefenseUpdate) (*db.ServiceDefense, error)
	ListServiceDefenses(taskID int64) ([]db.ServiceDefense, error)
}

// ServiceTargetKey is the stable (scheme,host) key stored in task_service_defenses.
// Query strings and paths are deliberately excluded so one service keeps one
// protection profile.
func ServiceTargetKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// ServiceDefenses tracks per-task target protection, caches preflight results,
// paces requests to detected WAFs, and asks the engine to pause only the current
// intent when block evidence is sustained. It is process-wide and safe for
// concurrent workers.
type ServiceDefenses struct {
	store  ServiceDefenseStore
	policy ServiceDefensePolicy

	mu    sync.Mutex
	gates map[string]*defenseGate

	pauseMu     sync.RWMutex
	pauseIntent func(taskID, intentID int64, reason string) error

	lookPath   func(string) (string, error)
	runWafw00f func(ctx context.Context, cfg HTTPRequestConfig, path, target string) (string, error)
	probe      func(ctx context.Context, cfg HTTPRequestConfig, target *url.URL, session, pivot string) (wafProbeResult, error)
	now        func() time.Time
	sleep      func(context.Context, time.Duration) error
}

type defenseGate struct {
	// mu serializes requests to one task+target and records the interval base.
	mu        sync.Mutex
	lastStart time.Time
	started   bool

	preflightMu sync.Mutex
	stateMu     sync.Mutex
	loaded      bool
	state       serviceDefenseState
}

type serviceDefenseState struct {
	WAFState    string
	BlockState  string
	Confidence  string
	EvidenceRef string
	Vendor      string
	Note        string
	LastStatus  int
	LastSeen    time.Time
	FirstSeen   time.Time

	Total403        int
	Total429        int
	TotalChallenge  int
	TotalReset      int
	TotalWAFBlocked int

	Consecutive403         int
	ConsecutiveChallenge   int
	ConsecutiveRateLimited int
	ConsecutiveWAFBlocked  int

	LastFingerprint string
	SameFingerprint int
	PausedIntent    int64
	PauseReason     string

	Details map[string]any
}

func NewServiceDefenses(store ServiceDefenseStore, policy ServiceDefensePolicy) *ServiceDefenses {
	if policy.RequestInterval <= 0 {
		policy.RequestInterval = defaultDefenseRequestInterval
	}
	if policy.PreflightTTL <= 0 {
		policy.PreflightTTL = defaultDefensePreflightTTL
	}
	return &ServiceDefenses{
		store:      store,
		policy:     policy,
		gates:      map[string]*defenseGate{},
		lookPath:   exec.LookPath,
		runWafw00f: defaultRunWafw00f,
		probe:      defaultProbeTarget,
		now:        func() time.Time { return time.Now().UTC() },
		sleep:      sleepContext,
	}
}

// SetPauseIntent wires the engine callback used when sustained blocking parks
// the current intent. nil keeps pacing and recording but never pauses.
func (s *ServiceDefenses) SetPauseIntent(fn func(taskID, intentID int64, reason string) error) {
	if s == nil {
		return
	}
	s.pauseMu.Lock()
	s.pauseIntent = fn
	s.pauseMu.Unlock()
}

func (s *ServiceDefenses) pauseHandler(taskID, intentID int64, reason string) {
	s.pauseMu.RLock()
	fn := s.pauseIntent
	s.pauseMu.RUnlock()
	if fn != nil && intentID > 0 {
		_ = fn(taskID, intentID, reason)
	}
}

func (s *ServiceDefenses) gate(taskID int64, target string) *defenseGate {
	key := strconv.FormatInt(taskID, 10) + "|" + target
	s.mu.Lock()
	defer s.mu.Unlock()
	gate := s.gates[key]
	if gate == nil {
		gate = &defenseGate{}
		s.gates[key] = gate
	}
	return gate
}

// Preflight returns the cached record when it is fresh, otherwise runs the
// optional wafw00f probe (or the pure-Go fallback), stores the result, and
// returns it. Errors never fail the caller's request: an unknown record is
// written and the request proceeds.
func (s *ServiceDefenses) Preflight(ctx context.Context, cfg HTTPRequestConfig, target *url.URL, session, pivot string, force bool) (*db.ServiceDefense, string) {
	if s == nil || s.store == nil || cfg.TaskID <= 0 || target == nil {
		return nil, ""
	}
	targetKey := ServiceTargetKey(target)
	if targetKey == "" {
		return nil, ""
	}
	gate := s.gate(cfg.TaskID, targetKey)
	gate.preflightMu.Lock()
	defer gate.preflightMu.Unlock()

	s.ensureLoaded(gate, cfg.TaskID, targetKey)
	gate.stateMu.Lock()
	hasExisting := !gate.state.LastSeen.IsZero()
	fresh := gate.loaded && hasExisting && s.now().Sub(gate.state.LastSeen) <= s.policy.PreflightTTL
	var existing *db.ServiceDefense
	if hasExisting {
		existing = s.recordFromState(cfg.TaskID, targetKey, gate.state)
	}
	gate.stateMu.Unlock()
	if fresh && !force {
		return existing, "预检缓存未过期"
	}

	result, err := s.probeTarget(ctx, cfg, target, session, pivot)
	note := result.Note
	if err != nil {
		note = "预检失败：" + err.Error()
		if existing != nil {
			return existing, note + "；沿用上次观察，实际请求继续"
		}
		result = wafProbeResult{WAFState: db.ServiceWAFUnknown, BlockState: db.ServiceBlockClear, Confidence: db.ServiceConfidenceLow, Note: note}
	}

	gate.stateMu.Lock()
	now := s.now()
	if gate.state.FirstSeen.IsZero() {
		gate.state.FirstSeen = now
	}
	gate.state.LastSeen = now
	gate.state.WAFState = result.WAFState
	gate.state.BlockState = result.BlockState
	gate.state.Confidence = result.Confidence
	if result.EvidenceRef != "" {
		gate.state.EvidenceRef = result.EvidenceRef
	}
	gate.state.Vendor = result.Vendor
	gate.state.Note = result.Note
	if result.Status > 0 {
		gate.state.LastStatus = result.Status
	}
	details := cloneDetails(gate.state.Details)
	for key, value := range result.Details {
		details[key] = value
	}
	details["preflight_at"] = now.Format(time.RFC3339)
	details["preflight_note"] = result.Note
	gate.state.Details = details
	gate.loaded = true
	snapshot := gate.state
	gate.stateMu.Unlock()

	record, saveErr := s.store.UpsertServiceDefense(db.ServiceDefenseUpdate{
		TaskID: cfg.TaskID, Target: targetKey, WAFState: snapshot.WAFState,
		BlockState: snapshot.BlockState, Confidence: snapshot.Confidence,
		EvidenceRef: snapshot.EvidenceRef, Details: snapshot.Details, LastSeen: now,
	})
	if saveErr != nil {
		note = appendNote(note, "防护记录写入失败："+saveErr.Error())
		return s.recordFromState(cfg.TaskID, targetKey, snapshot), note
	}
	if record == nil {
		return s.recordFromState(cfg.TaskID, targetKey, snapshot), note
	}
	return record, note
}

func (s *ServiceDefenses) ensureLoaded(gate *defenseGate, taskID int64, target string) {
	gate.stateMu.Lock()
	if gate.loaded {
		gate.stateMu.Unlock()
		return
	}
	gate.stateMu.Unlock()

	record, err := s.store.GetServiceDefense(taskID, target)
	if err != nil {
		record = nil
	}
	gate.stateMu.Lock()
	defer gate.stateMu.Unlock()
	if gate.loaded {
		return
	}
	gate.loaded = true
	if record == nil {
		gate.state = serviceDefenseState{WAFState: db.ServiceWAFUnknown, BlockState: db.ServiceBlockClear, Confidence: db.ServiceConfidenceLow}
		return
	}
	s.applyRecordLocked(&gate.state, record)
}

func (s *ServiceDefenses) applyRecordLocked(state *serviceDefenseState, record *db.ServiceDefense) {
	state.WAFState = record.WAFState
	state.BlockState = record.BlockState
	state.Confidence = record.Confidence
	state.EvidenceRef = record.EvidenceRef
	state.FirstSeen = record.FirstSeen
	state.LastSeen = record.LastSeen
	state.Details = decodeDetails(record.Details)
	state.Note, _ = state.Details["note"].(string)
	if vendor, ok := state.Details["waf_vendor"].(string); ok {
		state.Vendor = vendor
	}
	if status, ok := defenseJSONInt(state.Details["last_status"]); ok {
		state.LastStatus = status
	}
	if count, ok := defenseJSONInt(state.Details["plain_403"]); ok {
		state.Total403 = count
	}
	if count, ok := defenseJSONInt(state.Details["rate_limited"]); ok {
		state.Total429 = count
	}
	if count, ok := defenseJSONInt(state.Details["challenge"]); ok {
		state.TotalChallenge = count
	}
	if count, ok := defenseJSONInt(state.Details["connection_reset"]); ok {
		state.TotalReset = count
	}
	if count, ok := defenseJSONInt(state.Details["waf_blocked"]); ok {
		state.TotalWAFBlocked = count
	}
	if count, ok := defenseJSONInt(state.Details["same_fingerprint"]); ok {
		state.SameFingerprint = count
	}
	if fp, ok := state.Details["last_fingerprint"].(string); ok {
		state.LastFingerprint = fp
	}
	if paused, ok := defenseJSONInt(state.Details["paused_intent"]); ok {
		state.PausedIntent = int64(paused)
	}
}

func (s *ServiceDefenses) recordFromState(taskID int64, target string, state serviceDefenseState) *db.ServiceDefense {
	wafState := state.WAFState
	if wafState == "" {
		wafState = db.ServiceWAFUnknown
	}
	blockState := state.BlockState
	if blockState == "" {
		blockState = db.ServiceBlockClear
	}
	confidence := state.Confidence
	if confidence == "" {
		confidence = db.ServiceConfidenceLow
	}
	raw, _ := json.Marshal(state.Details)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	return &db.ServiceDefense{
		TaskID: taskID, Target: target, WAFState: wafState, BlockState: blockState,
		Confidence: confidence, EvidenceRef: state.EvidenceRef, Details: raw,
		FirstSeen: state.FirstSeen, LastSeen: state.LastSeen, UpdatedAt: s.now(),
	}
}

// Acquire serializes requests to one task+target and enforces the configured
// minimum interval when the target has a detected WAF. The returned release
// must be called when the exchange finishes. Non-WAF targets return a no-op.
func (s *ServiceDefenses) Acquire(ctx context.Context, taskID int64, target string, def *db.ServiceDefense) func() {
	if s == nil || def == nil || def.WAFState != db.ServiceWAFDetected {
		return func() {}
	}
	gate := s.gate(taskID, target)
	gate.mu.Lock()
	if gate.started {
		wait := s.policy.RequestInterval - s.now().Sub(gate.lastStart)
		if wait > 0 {
			_ = s.sleep(ctx, wait)
		}
	}
	gate.lastStart = s.now()
	gate.started = true
	return gate.mu.Unlock
}

// ObserveResponse classifies one real target response, updates counters, and
// pauses the current intent only when blocking is sustained. A plain 403 is
// counted but never pauses.
func (s *ServiceDefenses) ObserveResponse(ctx context.Context, taskID, intentID int64, target *url.URL, status int, headers http.Header, body []byte) {
	if s == nil || s.store == nil || taskID <= 0 || target == nil {
		return
	}
	targetKey := ServiceTargetKey(target)
	gate := s.gate(taskID, targetKey)
	s.ensureLoaded(gate, taskID, targetKey)

	analysis := analyzeWAFResponse(status, headers, body)
	fingerprint := responseFingerprint(status, headers, body)
	now := s.now()

	gate.stateMu.Lock()
	state := &gate.state
	state.LastSeen = now
	state.LastStatus = status
	if state.FirstSeen.IsZero() {
		state.FirstSeen = now
	}
	if analysis.Vendor != "" {
		state.WAFState = db.ServiceWAFDetected
		state.Vendor = analysis.Vendor
		state.Confidence = strongerConfidence(state.Confidence, analysis.Confidence)
	} else if status >= 200 && status < 400 {
		if state.WAFState == "" || state.WAFState == db.ServiceWAFUnknown {
			state.WAFState = db.ServiceWAFNotDetected
		}
	}
	if analysis.EvidenceRef != "" {
		state.EvidenceRef = analysis.EvidenceRef
	}
	if analysis.Note != "" {
		state.Note = analysis.Note
	}
	state.BlockState = analysis.BlockState

	success := status < 400 || status == http.StatusUnauthorized || status == http.StatusNotFound
	if success {
		state.Consecutive403 = 0
		state.ConsecutiveChallenge = 0
		state.ConsecutiveRateLimited = 0
		state.ConsecutiveWAFBlocked = 0
		state.SameFingerprint = 0
		state.LastFingerprint = ""
	} else {
		switch analysis.BlockState {
		case db.ServiceBlockChallenge:
			state.TotalChallenge++
			state.ConsecutiveChallenge++
			state.Consecutive403 = 0
			state.ConsecutiveRateLimited = 0
			state.ConsecutiveWAFBlocked = 0
		case db.ServiceBlockRateLimited:
			state.Total429++
			state.ConsecutiveRateLimited++
			state.Consecutive403 = 0
			state.ConsecutiveChallenge = 0
			state.ConsecutiveWAFBlocked = 0
		case db.ServiceBlockBlocked:
			state.TotalWAFBlocked++
			state.ConsecutiveWAFBlocked++
			state.Consecutive403 = 0
			state.ConsecutiveChallenge = 0
			state.ConsecutiveRateLimited = 0
		default:
			if status == http.StatusForbidden {
				state.Total403++
				state.Consecutive403++
				state.ConsecutiveChallenge = 0
				state.ConsecutiveRateLimited = 0
				state.ConsecutiveWAFBlocked = 0
			}
		}
		if fingerprint != "" && fingerprint == state.LastFingerprint {
			state.SameFingerprint++
		} else {
			state.SameFingerprint = 1
			state.LastFingerprint = fingerprint
		}
	}

	reason := sustainedBlockReason(state)
	shouldPause := reason != "" && intentID > 0 && state.PausedIntent != intentID
	if shouldPause {
		state.PausedIntent = intentID
		state.PauseReason = reason
	}
	state.Details = mergeDefenseDetails(state)
	snapshot := *state
	gate.stateMu.Unlock()

	record, err := s.store.UpsertServiceDefense(db.ServiceDefenseUpdate{
		TaskID: taskID, Target: targetKey, WAFState: snapshot.WAFState,
		BlockState: snapshot.BlockState, Confidence: snapshot.Confidence,
		EvidenceRef: snapshot.EvidenceRef, Details: snapshot.Details, LastSeen: now,
	})
	if err == nil && record != nil {
		gate.stateMu.Lock()
		gate.state.Details = decodeDetails(record.Details)
		gate.stateMu.Unlock()
	}
	if shouldPause {
		s.pauseHandler(taskID, intentID, reason)
	}
}

// ObserveError counts a target connection reset separately from HTTP blocking.
// It does not pause on its own.
func (s *ServiceDefenses) ObserveError(ctx context.Context, taskID, intentID int64, target *url.URL, cause error) {
	if s == nil || s.store == nil || taskID <= 0 || target == nil || cause == nil {
		return
	}
	text := strings.ToLower(cause.Error())
	reset := strings.Contains(text, "connection reset") || strings.Contains(text, "reset by peer") ||
		strings.Contains(text, "broken pipe") || strings.Contains(text, "unexpected eof") || strings.Contains(text, "eof")
	if !reset {
		return
	}
	targetKey := ServiceTargetKey(target)
	gate := s.gate(taskID, targetKey)
	s.ensureLoaded(gate, taskID, targetKey)
	now := s.now()
	gate.stateMu.Lock()
	if gate.state.FirstSeen.IsZero() {
		gate.state.FirstSeen = now
	}
	gate.state.LastSeen = now
	gate.state.TotalReset++
	gate.state.Details = mergeDefenseDetails(&gate.state)
	snapshot := gate.state
	gate.stateMu.Unlock()
	_, _ = s.store.UpsertServiceDefense(db.ServiceDefenseUpdate{
		TaskID: taskID, Target: targetKey, WAFState: snapshot.WAFState,
		BlockState: snapshot.BlockState, Confidence: snapshot.Confidence,
		EvidenceRef: snapshot.EvidenceRef, Details: snapshot.Details, LastSeen: now,
	})
}

// List returns the task's stored protection records (most recent first).
func (s *ServiceDefenses) List(taskID int64) ([]db.ServiceDefense, error) {
	if s == nil || s.store == nil || taskID <= 0 {
		return nil, nil
	}
	return s.store.ListServiceDefenses(taskID)
}

func (s *ServiceDefenses) probeTarget(ctx context.Context, cfg HTTPRequestConfig, target *url.URL, session, pivot string) (wafProbeResult, error) {
	if result, ok := s.tryWafw00f(ctx, cfg, target.String()); ok {
		return result, nil
	}
	if s.probe == nil {
		return wafProbeResult{}, errors.New("no defense probe configured")
	}
	return s.probe(ctx, cfg, target, session, pivot)
}

func (s *ServiceDefenses) tryWafw00f(ctx context.Context, cfg HTTPRequestConfig, target string) (wafProbeResult, bool) {
	if s.lookPath == nil || s.runWafw00f == nil {
		return wafProbeResult{}, false
	}
	path, err := s.lookPath("wafw00f")
	if err != nil || strings.TrimSpace(path) == "" {
		return wafProbeResult{}, false
	}
	out, err := s.runWafw00f(ctx, cfg, path, target)
	if strings.TrimSpace(out) == "" {
		return wafProbeResult{}, false
	}
	result, ok := parseWafw00fOutput(out)
	if !ok {
		return wafProbeResult{}, false
	}
	if err != nil {
		result.Note = appendNote(result.Note, "wafw00f 退出异常："+err.Error())
	}
	return result, true
}

func defaultRunWafw00f(ctx context.Context, cfg HTTPRequestConfig, path, target string) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, defenseWafw00fTimeout)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, path, target)
	cmd.Env = wafw00fEnv(cfg)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return "", err
	}
	return string(out), err
}

func wafw00fEnv(cfg HTTPRequestConfig) []string {
	env := os.Environ()
	if proxy := strings.TrimSpace(cfg.Proxy); proxy != "" {
		env = append(env,
			"HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy,
			"http_proxy="+proxy, "https_proxy="+proxy,
			"ALL_PROXY="+proxy, "all_proxy="+proxy,
		)
	}
	if ca := strings.TrimSpace(cfg.CACert); ca != "" {
		env = append(env, "SSL_CERT_FILE="+ca, "REQUESTS_CA_BUNDLE="+ca, "CURL_CA_BUNDLE="+ca)
	}
	return env
}

var (
	reWafw00fBehind   = regexp.MustCompile(`(?i)is behind (?:a )?(.+?) waf`)
	reWafw00fDetected = regexp.MustCompile(`(?i)detected waf[:\s]+(.+)`)
)

func parseWafw00fOutput(out string) (wafProbeResult, bool) {
	lower := strings.ToLower(out)
	if strings.Contains(lower, "no waf detected") {
		return wafProbeResult{
			WAFState: db.ServiceWAFNotDetected, BlockState: db.ServiceBlockClear,
			Confidence: db.ServiceConfidenceMedium, EvidenceRef: "wafw00f",
			Note: "wafw00f 未检测到 WAF", Details: map[string]any{"probe": "wafw00f"},
		}, true
	}
	vendor := ""
	if match := reWafw00fBehind.FindStringSubmatch(out); len(match) > 1 {
		vendor = strings.TrimSpace(match[1])
	} else if match := reWafw00fDetected.FindStringSubmatch(out); len(match) > 1 {
		vendor = strings.TrimSpace(match[1])
	}
	if vendor == "" && (strings.Contains(lower, "waf") && strings.Contains(lower, "detected")) {
		vendor = "unknown"
	}
	if vendor == "" {
		return wafProbeResult{}, false
	}
	return wafProbeResult{
		WAFState: db.ServiceWAFDetected, BlockState: db.ServiceBlockClear,
		Confidence: db.ServiceConfidenceMedium, EvidenceRef: "wafw00f",
		Vendor: vendor, Note: "wafw00f 识别：" + vendor,
		Details: map[string]any{"probe": "wafw00f", "waf_vendor": vendor},
	}, true
}

// defaultProbeTarget sends at most two low-risk GET requests: the requested URL
// and, only when the first response looks blocked, the same host's root path to
// compare fingerprints. Redirects are not followed and no Host/SNI value is
// altered.
func defaultProbeTarget(ctx context.Context, cfg HTTPRequestConfig, target *url.URL, session, pivot string) (wafProbeResult, error) {
	probeCfg := cfg
	probeCfg.Defenses = nil
	probeCfg.SkipDefenseCheck = true
	probeCfg.DefenseProbe = true
	probeCfg.OnResponse = nil
	probeCfg.OnExfil = nil

	requests := []*url.URL{target}
	var first *httpExchangeResult
	var firstErr error
	for i := range 2 {
		u := requests[i]
		in := httpRequestInput{URL: u.String(), Method: http.MethodGet, Session: session, Pivot: pivot, TimeoutSec: defenseProbeTimeout}
		ex, err := executeHTTPExchange(ctx, probeCfg, in, u, http.MethodGet, nil, nil, "", "auto", defenseProbeTimeout)
		if err != nil {
			if i == 0 {
				firstErr = err
				break
			}
			break
		}
		if i == 0 {
			first = ex
			if !probeNeedsSecondRequest(ex.StatusCode, ex.Headers, ex.Body) {
				break
			}
			root := &url.URL{Scheme: target.Scheme, Host: target.Host, Path: "/"}
			requests = append(requests, root)
			continue
		}
		return aggregateProbeResults(first, ex), nil
	}
	if first == nil {
		return wafProbeResult{}, firstErr
	}
	return aggregateProbeResults(first, nil), nil
}

func probeNeedsSecondRequest(status int, headers http.Header, body []byte) bool {
	if status == http.StatusForbidden || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		return true
	}
	if analyzeWAFResponse(status, headers, body).Challenge {
		return true
	}
	return false
}

func aggregateProbeResults(first, second *httpExchangeResult) wafProbeResult {
	analysis := analyzeWAFResponse(first.StatusCode, first.Headers, first.Body)
	details := map[string]any{"probe": "http", "last_status": first.StatusCode}
	if analysis.Vendor != "" {
		details["waf_vendor"] = analysis.Vendor
	}
	if analysis.Challenge {
		details["challenge"] = true
	}
	if second != nil {
		details["second_status"] = second.StatusCode
		if sameResponseFingerprint(first, second) {
			details["same_fingerprint"] = 2
		}
	}
	vendor := analysis.Vendor
	confidence := analysis.Confidence
	wafState := db.ServiceWAFUnknown
	switch {
	case vendor != "":
		wafState = db.ServiceWAFDetected
		if confidence == "" || confidence == db.ServiceConfidenceLow {
			confidence = db.ServiceConfidenceMedium
		}
	case first.StatusCode >= 200 && first.StatusCode < 400:
		wafState = db.ServiceWAFNotDetected
		confidence = db.ServiceConfidenceMedium
	}
	note := analysis.Note
	if first.StatusCode == http.StatusForbidden && vendor == "" && !analysis.Challenge {
		note = "普通 403，缺少 WAF 指纹，不据此断言 WAF"
	}
	if second != nil && sameResponseFingerprint(first, second) && wafState == db.ServiceWAFDetected {
		confidence = db.ServiceConfidenceHigh
		note = appendNote(note, "两次请求返回同指纹封禁响应")
	}
	return wafProbeResult{
		WAFState: wafState, BlockState: analysis.BlockState, Confidence: confidence,
		EvidenceRef: analysis.EvidenceRef, Vendor: vendor, Note: note,
		Status: first.StatusCode, Details: details,
	}
}

func sameResponseFingerprint(a, b *httpExchangeResult) bool {
	if a == nil || b == nil {
		return false
	}
	return a.StatusCode == b.StatusCode && len(a.Body) == len(b.Body) &&
		a.Headers.Get("Server") == b.Headers.Get("Server")
}

type wafProbeResult struct {
	WAFState    string
	BlockState  string
	Confidence  string
	EvidenceRef string
	Vendor      string
	Note        string
	Status      int
	Details     map[string]any
}

type wafAnalysis struct {
	Vendor      string
	Challenge   bool
	BlockState  string
	Confidence  string
	EvidenceRef string
	Note        string
}

var wafHeaderHints = []struct {
	Header   string
	Contains string
	Vendor   string
}{
	{"cf-ray", "", "Cloudflare"},
	{"server", "cloudflare", "Cloudflare"},
	{"cf-mitigated", "", "Cloudflare"},
	{"x-sucuri-id", "", "Sucuri"},
	{"x-sucuri-cache", "", "Sucuri"},
	{"x-akamai-transformed", "", "Akamai"},
	{"server", "akamaighost", "Akamai"},
	{"x-iinfo", "", "Imperva"},
	{"x-cdn", "incapsula", "Imperva Incapsula"},
	{"x-waf", "", "WAF"},
	{"x-protected-by", "", "WAF"},
	{"server", "bigip", "F5 BIG-IP"},
	{"x-wa-info", "", "F5 BIG-IP"},
	{"server", "barracuda", "Barracuda"},
	{"fortiwafsid", "", "FortiWeb"},
	{"x-amzn-waf-action", "", "AWS WAF"},
	{"server", "mod_security", "ModSecurity"},
}

var wafBodyHints = []struct {
	Marker string
	Vendor string
}{
	{"just a moment", "Cloudflare"},
	{"cf-chl", "Cloudflare"},
	{"attention required! | cloudflare", "Cloudflare"},
	{"incapsula incident id", "Imperva Incapsula"},
	{"request unsuccessful. incapsula", "Imperva Incapsula"},
	{"aws waf", "AWS WAF"},
	{"awswaf", "AWS WAF"},
	{"modsecurity", "ModSecurity"},
	{"barra_counter_session", "Barracuda"},
	{"sucuri", "Sucuri"},
	{"ddos protection by", "DDoS protection"},
}

var challengeMarkers = []string{
	"just a moment", "cf-chl", "challenge-platform", "checking your browser",
	"attention required", "enable javascript and cookies to continue",
	"captcha", "please verify you are a human", "ddos protection by",
}

func analyzeWAFResponse(status int, headers http.Header, body []byte) wafAnalysis {
	lowerBody := strings.ToLower(string(body))
	vendor := ""
	signature := ""
	for _, hint := range wafHeaderHints {
		value := strings.ToLower(strings.TrimSpace(headers.Get(hint.Header)))
		if value == "" {
			continue
		}
		if hint.Contains != "" && !strings.Contains(value, hint.Contains) {
			continue
		}
		vendor = hint.Vendor
		signature = strings.ToLower(hint.Header)
		break
	}
	for _, hint := range wafBodyHints {
		if vendor != "" {
			break
		}
		if strings.Contains(lowerBody, hint.Marker) {
			vendor = hint.Vendor
			signature = "body"
			break
		}
	}
	challenge := strings.Contains(strings.ToLower(headers.Get("cf-mitigated")), "challenge")
	if !challenge {
		for _, marker := range challengeMarkers {
			if strings.Contains(lowerBody, marker) {
				challenge = true
				break
			}
		}
	}

	block := db.ServiceBlockClear
	confidence := db.ServiceConfidenceLow
	note := ""
	evidence := ""
	switch {
	case status == http.StatusTooManyRequests:
		block = db.ServiceBlockRateLimited
		confidence = db.ServiceConfidenceMedium
	case challenge && (status == http.StatusForbidden || status == http.StatusServiceUnavailable || status == http.StatusOK || status == 0):
		block = db.ServiceBlockChallenge
		if vendor != "" {
			confidence = db.ServiceConfidenceHigh
		}
	case status == http.StatusForbidden && vendor != "":
		block = db.ServiceBlockBlocked
		confidence = db.ServiceConfidenceHigh
	case status == http.StatusForbidden:
		note = "普通 403，缺少 WAF 指纹，不据此断言 WAF"
		confidence = db.ServiceConfidenceLow
	}
	if vendor != "" {
		if confidence == db.ServiceConfidenceLow {
			confidence = db.ServiceConfidenceMedium
		}
		evidence = fmt.Sprintf("http:%d:%s", status, signature)
	} else if status > 0 {
		evidence = fmt.Sprintf("http:%d", status)
	}
	return wafAnalysis{
		Vendor: vendor, Challenge: challenge, BlockState: block,
		Confidence: confidence, EvidenceRef: evidence, Note: note,
	}
}

func responseFingerprint(status int, headers http.Header, body []byte) string {
	if status == 0 {
		return ""
	}
	return fmt.Sprintf("%d|%s|%s|%d", status,
		strings.ToLower(headers.Get("Server")),
		strings.ToLower(headers.Get("Content-Type")),
		len(body))
}

func sustainedBlockReason(state *serviceDefenseState) string {
	switch {
	case state.ConsecutiveChallenge >= 3:
		return fmt.Sprintf("目标连续返回 %d 次挑战页，暂停当前意图，其他意图继续", state.ConsecutiveChallenge)
	case state.ConsecutiveRateLimited >= 3:
		return fmt.Sprintf("目标连续返回 %d 次 429 限流，暂停当前意图，其他意图继续", state.ConsecutiveRateLimited)
	case state.ConsecutiveWAFBlocked >= 5 && state.SameFingerprint >= 3:
		return fmt.Sprintf("目标连续返回 %d 次同指纹 WAF 封禁，暂停当前意图，其他意图继续", state.ConsecutiveWAFBlocked)
	}
	return ""
}

func mergeDefenseDetails(state *serviceDefenseState) map[string]any {
	details := cloneDetails(state.Details)
	details["waf_vendor"] = state.Vendor
	details["last_status"] = state.LastStatus
	details["plain_403"] = state.Total403
	details["rate_limited"] = state.Total429
	details["challenge"] = state.TotalChallenge
	details["waf_blocked"] = state.TotalWAFBlocked
	details["connection_reset"] = state.TotalReset
	details["same_fingerprint"] = state.SameFingerprint
	details["last_fingerprint"] = state.LastFingerprint
	details["consecutive_403"] = state.Consecutive403
	details["consecutive_challenge"] = state.ConsecutiveChallenge
	details["consecutive_rate_limited"] = state.ConsecutiveRateLimited
	details["consecutive_waf_blocked"] = state.ConsecutiveWAFBlocked
	if state.Note != "" {
		details["note"] = state.Note
	}
	if state.PausedIntent > 0 {
		details["paused"] = true
		details["paused_intent"] = state.PausedIntent
		details["pause_reason"] = state.PauseReason
	}
	return details
}

func decodeDetails(raw json.RawMessage) map[string]any {
	out := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func cloneDetails(src map[string]any) map[string]any {
	out := make(map[string]any, len(src)+8)
	for key, value := range src {
		out[key] = value
	}
	return out
}

func strongerConfidence(a, b string) string {
	rank := map[string]int{db.ServiceConfidenceLow: 1, db.ServiceConfidenceMedium: 2, db.ServiceConfidenceHigh: 3}
	if rank[b] > rank[a] {
		return b
	}
	if rank[a] == 0 {
		return b
	}
	return a
}

func defenseJSONInt(value any) (int, bool) {
	switch v := value.(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	case int64:
		return int(v), true
	case json.Number:
		n, err := v.Int64()
		return int(n), err == nil
	}
	return 0, false
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// defenseTacticalLines renders the current intent's protection state and the
// most recent block for the worker's tactical context.
func (t *ToolSet) defenseTacticalLines(assetIDs []int64) []string {
	if t.defenses == nil || t.taskID <= 0 {
		return nil
	}
	records, err := t.defenses.List(t.taskID)
	if err != nil || len(records) == 0 {
		return nil
	}
	hosts := map[string]bool{}
	if t.as != nil && len(assetIDs) > 0 {
		if assets, err := t.as.GetByIDs(assetIDs); err == nil {
			for _, asset := range assets {
				for _, value := range []string{asset.Domain, asset.IP, asset.URL} {
					if host := assetHost(value); host != "" {
						hosts[host] = true
					}
				}
			}
		}
	}
	lines := make([]string, 0, 4)
	var latestBlock *db.ServiceDefense
	for i := range records {
		record := &records[i]
		if len(hosts) > 0 && !serviceDefenseMatchesHosts(record.Target, hosts) {
			continue
		}
		lines = append(lines, formatDefenseLine(record))
		if latestBlock == nil && record.BlockState != db.ServiceBlockClear {
			latestBlock = record
		}
		if len(lines) >= 3 {
			break
		}
	}
	if latestBlock != nil {
		lines = append(lines, "最近封禁："+formatDefenseLine(latestBlock))
	}
	return lines
}

func (t *ToolSet) serviceDefenseSummaries(limit int) []map[string]any {
	if t.defenses == nil || t.taskID <= 0 {
		return nil
	}
	records, err := t.defenses.List(t.taskID)
	if err != nil || len(records) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(records) {
		limit = len(records)
	}
	out := make([]map[string]any, 0, limit)
	for i := range limit {
		record := records[i]
		item := map[string]any{
			"target": record.Target, "waf_state": record.WAFState,
			"block_state": record.BlockState, "confidence": record.Confidence,
			"last_seen": record.LastSeen.Format(time.RFC3339),
		}
		if record.EvidenceRef != "" {
			item["evidence_ref"] = record.EvidenceRef
		}
		details := decodeDetails(record.Details)
		if note, _ := details["note"].(string); note != "" {
			item["note"] = note
		}
		out = append(out, item)
	}
	return out
}

func formatDefenseLine(record *db.ServiceDefense) string {
	if record == nil {
		return ""
	}
	details := decodeDetails(record.Details)
	parts := []string{
		"目标防护 " + record.Target,
		"WAF=" + record.WAFState,
		"封禁=" + record.BlockState,
		"置信=" + record.Confidence,
	}
	if note, _ := details["note"].(string); strings.TrimSpace(note) != "" {
		parts = append(parts, "说明="+oneLineRunes(note, 100))
	}
	if !record.LastSeen.IsZero() {
		parts = append(parts, "最近="+record.LastSeen.Format("2006-01-02 15:04"))
	}
	return strings.Join(parts, " ")
}

func serviceDefenseMatchesHosts(target string, hosts map[string]bool) bool {
	lower := strings.ToLower(target)
	for host := range hosts {
		if host != "" && strings.Contains(lower, host) {
			return true
		}
	}
	return false
}

func assetHost(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil {
			return strings.ToLower(u.Hostname())
		}
	}
	if idx := strings.IndexAny(value, "/?#"); idx >= 0 {
		value = value[:idx]
	}
	if host, _, found := strings.Cut(value, ":"); found {
		return host
	}
	return value
}
