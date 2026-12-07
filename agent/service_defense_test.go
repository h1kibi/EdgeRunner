package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type memoryDefenseStore struct {
	mu      sync.Mutex
	rows    map[string]*db.ServiceDefense
	getErr  error
	saveErr error
}

func newMemoryDefenseStore() *memoryDefenseStore {
	return &memoryDefenseStore{rows: map[string]*db.ServiceDefense{}}
}

func defenseStoreKey(taskID int64, target string) string {
	return target + "|" + strconv.FormatInt(taskID, 10)
}

func (s *memoryDefenseStore) GetServiceDefense(taskID int64, target string) (*db.ServiceDefense, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return nil, s.getErr
	}
	row := s.rows[defenseStoreKey(taskID, target)]
	if row == nil {
		return nil, nil
	}
	copy := *row
	copy.Details = append(json.RawMessage(nil), row.Details...)
	return &copy, nil
}

func (s *memoryDefenseStore) UpsertServiceDefense(update db.ServiceDefenseUpdate) (*db.ServiceDefense, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return nil, s.saveErr
	}
	key := defenseStoreKey(update.TaskID, update.Target)
	now := update.LastSeen
	if now.IsZero() {
		now = time.Now().UTC()
	}
	raw, _ := json.Marshal(update.Details)
	row := s.rows[key]
	if row == nil {
		row = &db.ServiceDefense{TaskID: update.TaskID, Target: update.Target, FirstSeen: now}
		s.rows[key] = row
	}
	if update.WAFState != "" && !(update.WAFState == db.ServiceWAFUnknown && row.WAFState != "" && row.WAFState != db.ServiceWAFUnknown) {
		row.WAFState = update.WAFState
	}
	if update.BlockState != "" {
		row.BlockState = update.BlockState
	}
	if update.Confidence != "" {
		row.Confidence = update.Confidence
	}
	if update.EvidenceRef != "" {
		row.EvidenceRef = update.EvidenceRef
	}
	row.Details = raw
	row.LastSeen = now
	row.UpdatedAt = now
	copy := *row
	copy.Details = append(json.RawMessage(nil), row.Details...)
	return &copy, nil
}

func (s *memoryDefenseStore) ListServiceDefenses(taskID int64) ([]db.ServiceDefense, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]db.ServiceDefense, 0, len(s.rows))
	for _, row := range s.rows {
		if row.TaskID == taskID {
			out = append(out, *row)
		}
	}
	return out, nil
}

func TestPlain403CountsButDoesNotPause(t *testing.T) {
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, DefaultServiceDefensePolicy())
	var pauses []string
	sd.SetPauseIntent(func(taskID, intentID int64, reason string) error {
		pauses = append(pauses, reason)
		return nil
	})
	target, _ := url.Parse("http://plain.example.test/")
	headers := http.Header{"Content-Type": {"text/html"}}
	for range 5 {
		sd.ObserveResponse(context.Background(), 11, 77, target, http.StatusForbidden, headers, []byte("Forbidden"))
	}
	if len(pauses) != 0 {
		t.Fatalf("plain 403 paused: %v", pauses)
	}
	record, err := store.GetServiceDefense(11, ServiceTargetKey(target))
	if err != nil || record == nil {
		t.Fatalf("record=%+v err=%v", record, err)
	}
	if record.WAFState == db.ServiceWAFDetected {
		t.Fatalf("single plain 403 asserted WAF: %+v", record)
	}
	var details map[string]any
	_ = json.Unmarshal(record.Details, &details)
	if got, _ := details["plain_403"].(float64); int(got) != 5 {
		t.Fatalf("plain_403=%v want 5 (%s)", details["plain_403"], record.Details)
	}
}

func TestRepeatedChallengePausesCurrentIntent(t *testing.T) {
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, DefaultServiceDefensePolicy())
	var pauses []string
	sd.SetPauseIntent(func(taskID, intentID int64, reason string) error {
		if taskID != 11 || intentID != 77 {
			t.Fatalf("pause callback got task=%d intent=%d", taskID, intentID)
		}
		pauses = append(pauses, reason)
		return nil
	})
	target, _ := url.Parse("https://waf.example.test/")
	headers := http.Header{"Cf-Ray": {"abc123"}, "Content-Type": {"text/html"}}
	body := []byte("<html><title>Just a moment...</title><div id=\"cf-chl\"></div></html>")
	for range 3 {
		sd.ObserveResponse(context.Background(), 11, 77, target, http.StatusForbidden, headers, body)
	}
	if len(pauses) != 1 {
		t.Fatalf("pauses=%v want 1", pauses)
	}
	if !strings.Contains(pauses[0], "挑战") {
		t.Fatalf("pause reason=%q", pauses[0])
	}
	record, _ := store.GetServiceDefense(11, ServiceTargetKey(target))
	if record == nil || record.WAFState != db.ServiceWAFDetected || record.BlockState != db.ServiceBlockChallenge {
		t.Fatalf("record=%+v", record)
	}
}

func TestDetectedWAFEnforcesRequestInterval(t *testing.T) {
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, ServiceDefensePolicy{RequestInterval: time.Second, PreflightTTL: time.Hour})
	now := time.Unix(1000, 0)
	var slept []time.Duration
	sd.now = func() time.Time { return now }
	sd.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		now = now.Add(d)
		return nil
	}
	target, _ := url.Parse("https://waf.example.test/")
	sd.ObserveResponse(context.Background(), 21, 1, target, http.StatusOK, http.Header{"Cf-Ray": {"x"}}, []byte("ok"))
	record, _ := store.GetServiceDefense(21, ServiceTargetKey(target))
	if record == nil || record.WAFState != db.ServiceWAFDetected {
		t.Fatalf("record=%+v", record)
	}
	release := sd.Acquire(context.Background(), 21, ServiceTargetKey(target), record)
	release()
	release = sd.Acquire(context.Background(), 21, ServiceTargetKey(target), record)
	release()
	if len(slept) != 1 || slept[0] != time.Second {
		t.Fatalf("slept=%v want [1s]", slept)
	}

	// Undetected targets keep the original request rhythm.
	plainStore := newMemoryDefenseStore()
	plain := NewServiceDefenses(plainStore, ServiceDefensePolicy{RequestInterval: time.Second, PreflightTTL: time.Hour})
	slept = nil
	plain.now = func() time.Time { return now }
	plain.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}
	plainTarget, _ := url.Parse("https://clear.example.test/")
	plain.ObserveResponse(context.Background(), 22, 1, plainTarget, http.StatusOK, nil, []byte("ok"))
	plainRecord, _ := plainStore.GetServiceDefense(22, ServiceTargetKey(plainTarget))
	release = plain.Acquire(context.Background(), 22, ServiceTargetKey(plainTarget), plainRecord)
	release()
	release = plain.Acquire(context.Background(), 22, ServiceTargetKey(plainTarget), plainRecord)
	release()
	if len(slept) != 0 {
		t.Fatalf("undetected target was paced: %v", slept)
	}
}

func TestWafw00fMissingFallsBackToGoProbe(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cf-Ray", "abc")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html>blocked</html>"))
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL + "/app")
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, DefaultServiceDefensePolicy())
	sd.lookPath = func(string) (string, error) { return "", errors.New("not installed") }
	cfg := HTTPRequestConfig{TaskID: 31}
	record, _ := sd.Preflight(context.Background(), cfg, target, "default", "", true)
	if record == nil || record.WAFState != db.ServiceWAFDetected {
		t.Fatalf("record=%+v", record)
	}
	if hits.Load() > 2 {
		t.Fatalf("preflight sent %d requests, want <=2", hits.Load())
	}
}

func TestPreflightCacheAvoidsRepeatedProbe(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, DefaultServiceDefensePolicy())
	sd.lookPath = func(string) (string, error) { return "", errors.New("not installed") }
	cfg := HTTPRequestConfig{TaskID: 32}
	if record, _ := sd.Preflight(context.Background(), cfg, target, "default", "", false); record == nil {
		t.Fatal("first preflight returned nil")
	}
	first := hits.Load()
	if record, _ := sd.Preflight(context.Background(), cfg, target, "default", "", false); record == nil {
		t.Fatal("cached preflight returned nil")
	}
	if hits.Load() != first {
		t.Fatalf("fresh cache still probed: %d -> %d", first, hits.Load())
	}
}

func TestPreflightFailureDoesNotBlockActualRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("actual response"))
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL + "/real")
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, DefaultServiceDefensePolicy())
	sd.lookPath = func(string) (string, error) { return "", errors.New("not installed") }
	sd.probe = func(context.Context, HTTPRequestConfig, *url.URL, string, string) (wafProbeResult, error) {
		return wafProbeResult{}, errors.New("probe unavailable")
	}
	cfg := HTTPRequestConfig{TaskID: 33, Defenses: sd}
	in := httpRequestInput{URL: target.String(), Method: http.MethodGet, TimeoutSec: 5}
	ex, err := executeHTTPExchange(context.Background(), cfg, in, target, http.MethodGet, nil, nil, "", "auto", 5)
	if err != nil {
		t.Fatalf("actual request failed after preflight error: %v", err)
	}
	if ex.StatusCode != http.StatusOK || string(ex.Body) != "actual response" {
		t.Fatalf("unexpected exchange: %d %q", ex.StatusCode, ex.Body)
	}
	record, _ := store.GetServiceDefense(33, ServiceTargetKey(target))
	if record == nil {
		t.Fatal("preflight failure was not recorded")
	}
	// The successful real request may promote the profile to not_detected; the
	// failed preflight must not turn into a detected WAF or block the request.
	if record.WAFState == db.ServiceWAFDetected {
		t.Fatalf("failed preflight asserted a WAF: %+v", record)
	}
	var details map[string]any
	_ = json.Unmarshal(record.Details, &details)
	note, _ := details["preflight_note"].(string)
	if !strings.Contains(note, "预检失败") {
		t.Fatalf("preflight failure note missing: %v (%s)", details["preflight_note"], record.Details)
	}
}

func TestWafCheckToolReturnsDefenseFields(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cf-Ray", "tool-abc")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("blocked"))
	}))
	defer server.Close()
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, DefaultServiceDefensePolicy())
	sd.lookPath = func(string) (string, error) { return "", errors.New("not installed") }
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(7)
	ts.SetServiceDefenses(sd)
	res, err := ts.wafCheck().Call(context.Background(), json.RawMessage(`{"url":"`+server.URL+`/app"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("waf_check failed: %s", res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode waf_check: %v (%s)", err, res.Flatten())
	}
	if out["waf_state"] != db.ServiceWAFDetected || out["block_state"] != db.ServiceBlockBlocked {
		t.Fatalf("waf_check result=%v", out)
	}
	if _, ok := out["confidence"]; !ok {
		t.Fatalf("confidence missing: %v", out)
	}
	if _, ok := out["evidence_ref"]; !ok {
		t.Fatalf("evidence_ref missing: %v", out)
	}
	if hits.Load() > 2 {
		t.Fatalf("waf_check sent %d requests", hits.Load())
	}
}

func TestConnectionResetIsCountedSeparately(t *testing.T) {
	store := newMemoryDefenseStore()
	sd := NewServiceDefenses(store, DefaultServiceDefensePolicy())
	target, _ := url.Parse("http://reset.example.test/")
	sd.ObserveError(context.Background(), 41, 1, target, errors.New("read tcp: connection reset by peer"))
	record, _ := store.GetServiceDefense(41, ServiceTargetKey(target))
	if record == nil {
		t.Fatal("reset not recorded")
	}
	var details map[string]any
	_ = json.Unmarshal(record.Details, &details)
	if got, _ := details["connection_reset"].(float64); int(got) != 1 {
		t.Fatalf("connection_reset=%v (%s)", details["connection_reset"], record.Details)
	}
}
