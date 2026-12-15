package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type savedSetting struct {
	value string
	ok    bool
}

func cleanProxyPoolSettings(t *testing.T, m *Manager) {
	t.Helper()
	keys := []string{
		settingProxyPoolEntries,
		settingProxyPoolSettings,
		settingProxyPoolActiveID,
		settingProxyPoolSwitches,
		settingProxyPoolPausedTask,
		settingGlobalProxy,
	}
	saved := map[string]savedSetting{}
	for _, k := range keys {
		v, ok, err := m.pg.GetSetting(k)
		if err == nil {
			saved[k] = savedSetting{value: v, ok: ok}
		}
		if err := m.pg.DeleteSetting(k); err != nil {
			t.Fatalf("reset setting %s: %v", k, err)
		}
	}
	t.Cleanup(func() {
		for k, s := range saved {
			if s.ok {
				_ = m.pg.SetSetting(k, s.value)
			} else {
				_ = m.pg.DeleteSetting(k)
			}
		}
	})
}

func newProxyTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	cleanProxyPoolSettings(t, m)
	m.proxyPool = newProxyPool(m.pg, m.vault)
	m.globalProxy = ""
	t.Cleanup(func() { _ = m.Close() })
	return m
}

// startForwardProxy runs a local HTTP forward proxy. When fail is true it returns
// HTTP 502 instead of forwarding, so tests can toggle the same proxy entry health.
func startForwardProxy(t *testing.T) (*httptest.Server, *atomic.Bool) {
	t.Helper()
	var fail atomic.Bool
	tr := &http.Transport{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "proxy unavailable", http.StatusBadGateway)
			return
		}
		out := r.Clone(r.Context())
		out.RequestURI = ""
		resp, err := tr.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv, &fail
}

func TestProxyPoolEntryCRUDMaskingAndValidation(t *testing.T) {
	m := newProxyTestManager(t)
	raw := "http://user:secretpass@127.0.0.1:18080"
	view, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "节点 A", URL: raw})
	if err != nil {
		t.Fatalf("add entry: %v", err)
	}
	if view.ID == 0 || view.Name != "节点 A" || !view.Enabled || view.Health != ProxyHealthUnknown {
		t.Fatalf("unexpected entry view: %+v", view)
	}
	if strings.Contains(view.URL, "secretpass") || !strings.Contains(view.URL, "***") {
		t.Fatalf("url not masked: %q", view.URL)
	}
	payload := m.ProxyPoolPayload()
	if len(payload.Entries) != 1 || strings.Contains(payload.Entries[0].URL, "secretpass") {
		t.Fatalf("payload leaked credentials: %+v", payload.Entries)
	}
	stored, ok, err := m.pg.GetSetting(settingProxyPoolEntries)
	if err != nil || !ok || strings.Contains(stored, "secretpass") || strings.Contains(stored, "user:") {
		t.Fatalf("persisted proxy entries contain plaintext credentials: ok=%v err=%v value=%s", ok, err, stored)
	}
	reloaded := newProxyPool(m.pg, m.vault)
	if len(reloaded.entries) != 1 || reloaded.entries[0].URL != raw {
		t.Fatalf("proxy entry did not decrypt on reload: %+v", reloaded.entries)
	}
	// raw URL remains available internally for dialing
	if got := m.resolveEffectiveProxy(); got != "" {
		t.Fatalf("no active entry expected, got %q", got)
	}
	if _, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{URL: ""}); err == nil || !isProxyInvalid(err) {
		t.Fatalf("empty url should be invalid, got %v", err)
	}
	if _, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{URL: "ftp://host:21"}); err == nil || !isProxyInvalid(err) {
		t.Fatalf("ftp url should be invalid, got %v", err)
	}
	// update name + url resets health
	if _, err := m.ProxyPoolUpdateEntry(view.ID, nil, new("socks5://a:b@127.0.0.1:1080"), nil); err != nil {
		t.Fatalf("update entry: %v", err)
	}
	payload = m.ProxyPoolPayload()
	if payload.Entries[0].Health != ProxyHealthUnknown || strings.Contains(payload.Entries[0].URL, ":b@") {
		t.Fatalf("update/mask wrong: %+v", payload.Entries[0])
	}
	if err := m.ProxyPoolDeleteEntry(view.ID); err != nil {
		t.Fatalf("delete entry: %v", err)
	}
	if len(m.ProxyPoolPayload().Entries) != 0 {
		t.Fatalf("entry not deleted")
	}
	if err := m.ProxyPoolDeleteEntry(view.ID); err == nil {
		t.Fatal("deleting missing entry should fail")
	}
}

func isProxyInvalid(err error) bool {
	return err != nil && strings.Contains(err.Error(), "代理池参数无效")
}

func TestProxyPoolSettingsValidation(t *testing.T) {
	m := newProxyTestManager(t)
	badInt := 0
	badNeg := -5
	badStrategy := "round-robin"
	badProbe := "file:///etc/passwd"
	cases := []ProxyPoolSettingsPatch{
		{ProbeURL: &badProbe},
		{RotateIntervalSeconds: &badInt},
		{RotateIntervalSeconds: &badNeg},
		{HealthFailThreshold: &badInt},
		{HealthCooldownSeconds: &badInt},
		{HealthCheckIntervalSeconds: &badInt},
		{RotateStrategy: &badStrategy},
	}
	for i, patch := range cases {
		if _, err := m.ProxyPoolUpdateSettings(patch); err == nil || !isProxyInvalid(err) {
			t.Fatalf("case %d: expected invalid error, got %v", i, err)
		}
	}
	s := m.ProxyPoolPayload().Settings
	if s.RotateIntervalSeconds != 300 || s.HealthFailThreshold != 3 || s.HealthCooldownSeconds != 60 || s.HealthCheckIntervalSeconds != 30 || s.RotateStrategy != ProxyRotateSequential {
		t.Fatalf("defaults changed after invalid updates: %+v", s)
	}
	probe := "http://127.0.0.1:9999/ip"
	interval := 45
	threshold := 2
	cooldown := 15
	check := 10
	strategy := ProxyRotateRandom
	timed := true
	onFailure := true
	got, err := m.ProxyPoolUpdateSettings(ProxyPoolSettingsPatch{
		ProbeURL: &probe, RotateTimedEnabled: &timed, RotateIntervalSeconds: &interval,
		RotateOnFailure: &onFailure, RotateStrategy: &strategy, HealthFailThreshold: &threshold,
		HealthCooldownSeconds: &cooldown, HealthCheckIntervalSeconds: &check,
	})
	if err != nil {
		t.Fatalf("valid settings update: %v", err)
	}
	if got.ProbeURL != probe || got.RotateStrategy != ProxyRotateRandom || got.HealthFailThreshold != threshold || !got.RotateTimedEnabled || !got.RotateOnFailure {
		t.Fatalf("settings not persisted: %+v", got)
	}
}

func TestProxyPoolActivateFallbackWithGlobalProxy(t *testing.T) {
	m := newProxyTestManager(t)
	fallback := "http://127.0.0.1:19000"
	if err := m.SetGlobalProxy(fallback); err != nil {
		t.Fatalf("set global proxy: %v", err)
	}
	if m.GlobalProxy() != fallback {
		t.Fatalf("GlobalProxy = %q, want %q", m.GlobalProxy(), fallback)
	}
	a, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "A", URL: "http://user:pa@127.0.0.1:19001"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "B", URL: "http://127.0.0.1:19002"})
	if err != nil {
		t.Fatal(err)
	}
	// disabled entry cannot be activated
	if _, err := m.ProxyPoolUpdateEntry(b.ID, nil, nil, new(false)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ProxyPoolActivateEntry(b.ID, ""); err == nil || !isProxyInvalid(err) {
		t.Fatalf("activating disabled entry should fail, got %v", err)
	}
	if _, err := m.ProxyPoolActivateEntry(a.ID, ""); err != nil {
		t.Fatalf("activate A: %v", err)
	}
	if got := m.GlobalProxy(); got != "http://user:pa@127.0.0.1:19001" {
		t.Fatalf("active entry not applied: %q", got)
	}
	if got := m.ConfiguredGlobalProxy(); got != fallback {
		t.Fatalf("configured fallback exposed active pool URL: %q", got)
	}
	payload := m.ProxyPoolPayload()
	if payload.ActiveID != a.ID || payload.EffectiveProxy == "" || strings.Contains(payload.EffectiveProxy, ":pa@") {
		t.Fatalf("payload active/effective wrong: %+v", payload)
	}
	// changing global_proxy while pool active only updates fallback
	newFallback := "http://127.0.0.1:19010"
	if err := m.SetGlobalProxy(newFallback); err != nil {
		t.Fatal(err)
	}
	if got := m.GlobalProxy(); got != "http://user:pa@127.0.0.1:19001" {
		t.Fatalf("active entry should override new fallback, got %q", got)
	}
	if got := m.ConfiguredGlobalProxy(); got != newFallback {
		t.Fatalf("configured fallback = %q, want %q", got, newFallback)
	}
	// deleting active entry with no other healthy entry falls back to global_proxy
	if err := m.ProxyPoolDeleteEntry(a.ID); err != nil {
		t.Fatal(err)
	}
	if got := m.GlobalProxy(); got != newFallback {
		t.Fatalf("after deleting active, GlobalProxy = %q, want %q", got, newFallback)
	}
	payload = m.ProxyPoolPayload()
	if payload.ActiveID != 0 || len(payload.Switches) == 0 || payload.Switches[len(payload.Switches)-1].Reason != "fallback" {
		t.Fatalf("fallback switch not recorded: %+v", payload.Switches)
	}
	// clearing all entries with no global proxy returns to direct
	if err := m.SetGlobalProxy(""); err != nil {
		t.Fatal(err)
	}
	if got := m.GlobalProxy(); got != "" {
		t.Fatalf("expected direct, got %q", got)
	}
}

func TestProxyPoolProbeHealthCooldownAndRotation(t *testing.T) {
	m := newProxyTestManager(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"origin":"203.0.113.7, 10.0.0.1"}`))
	}))
	defer target.Close()
	proxyA, failA := startForwardProxy(t)
	proxyB, failB := startForwardProxy(t)

	probe := target.URL + "/ip"
	threshold := 2
	cooldown := 60
	checkInterval := 10
	strategy := ProxyRotateSequential
	onFailure := true
	if _, err := m.ProxyPoolUpdateSettings(ProxyPoolSettingsPatch{
		ProbeURL: &probe, RotateOnFailure: &onFailure, HealthFailThreshold: &threshold,
		HealthCooldownSeconds: &cooldown, HealthCheckIntervalSeconds: &checkInterval, RotateStrategy: &strategy,
	}); err != nil {
		t.Fatal(err)
	}
	a, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "A", URL: proxyA.URL})
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "B", URL: proxyB.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ProxyPoolActivateEntry(a.ID, ""); err != nil {
		t.Fatal(err)
	}
	// deterministic clock for cooldown checks
	base := time.Unix(1700000000, 0)
	var clockMu sync.Mutex
	current := base
	m.proxyPool.mu.Lock()
	m.proxyPool.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return current
	}
	m.proxyPool.mu.Unlock()

	resA, err := m.ProxyPoolTestEntry(context.Background(), a.ID, "")
	if err != nil || !resA.OK || resA.ExitIP != "203.0.113.7" {
		t.Fatalf("probe A success failed: %+v err=%v", resA, err)
	}
	resB, err := m.ProxyPoolTestEntry(context.Background(), b.ID, "")
	if err != nil || !resB.OK {
		t.Fatalf("probe B success failed: %+v err=%v", resB, err)
	}
	payload := m.ProxyPoolPayload()
	if payload.Entries[0].Health != ProxyHealthHealthy || payload.Entries[0].ConsecutiveFailures != 0 {
		t.Fatalf("A should be healthy: %+v", payload.Entries[0])
	}

	// force A unhealthy; two failures reach threshold and enter cooling
	failA.Store(true)
	for i := range 2 {
		res, err := m.ProxyPoolTestEntry(context.Background(), a.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		if res.OK || res.Error == "" {
			t.Fatalf("expected probe failure %d, got %+v", i, res)
		}
	}
	payload = m.ProxyPoolPayload()
	if payload.Entries[0].Health != ProxyHealthCooling || payload.Entries[0].ConsecutiveFailures != 2 || payload.Entries[0].CooldownUntil != base.Unix()+60 {
		t.Fatalf("A should be cooling: %+v", payload.Entries[0])
	}
	if !m.ProxyPoolUnavailable() {
		t.Fatal("active A is cooling, pool should be unavailable even while B is healthy")
	}
	// rotating on failure switches away from unhealthy active A to healthy B
	if !m.maybeAutoRotate() {
		t.Fatal("expected failure rotation to switch to B")
	}
	if m.ProxyPoolUnavailable() || !m.ProxyPoolActiveHealthy() {
		t.Fatal("pool should recover after activating healthy B")
	}
	payload = m.ProxyPoolPayload()
	if payload.ActiveID != b.ID {
		t.Fatalf("active_id = %d, want B=%d", payload.ActiveID, b.ID)
	}
	if detail := payload.Switches[len(payload.Switches)-1].Detail; detail != "当前代理故障，自动轮换" {
		t.Fatalf("switch detail = %q", detail)
	}
	if payload.Switches[len(payload.Switches)-1].Reason != "failure" {
		t.Fatalf("switch reason = %q", payload.Switches[len(payload.Switches)-1].Reason)
	}
	// while A is cooling, automatic probing must skip it
	probed := m.probeDueEnabledEntries(context.Background())
	if probed != 1 {
		t.Fatalf("auto probe count = %d, want 1 (B only)", probed)
	}
	// after cooldown expires A can be probed again; make it healthy
	failA.Store(false)
	clockMu.Lock()
	current = current.Add(61 * time.Second)
	clockMu.Unlock()
	m.proxyPool.mu.Lock()
	m.proxyPool.lastProbeAt = current.Add(-time.Hour)
	m.proxyPool.mu.Unlock()
	probed = m.probeDueEnabledEntries(context.Background())
	if probed != 2 {
		t.Fatalf("after cooldown auto probe count = %d, want 2", probed)
	}
	payload = m.ProxyPoolPayload()
	if payload.Entries[0].Health != ProxyHealthHealthy || payload.Entries[0].ConsecutiveFailures != 0 {
		t.Fatalf("A should recover after cooldown: %+v", payload.Entries[0])
	}
	// both A and B unhealthy -> pool unavailable (all enabled cooling)
	failA.Store(true)
	failB.Store(true)
	for range 2 {
		if _, err := m.ProxyPoolTestEntry(context.Background(), b.ID, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := m.ProxyPoolTestEntry(context.Background(), a.ID, ""); err != nil {
			t.Fatal(err)
		}
	}
	if !m.ProxyPoolUnavailable() {
		t.Fatal("pool should be unavailable when all enabled entries are cooling")
	}
}

func TestProxyPoolTimedRotationAndPersistenceConcurrency(t *testing.T) {
	m := newProxyTestManager(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.9"))
	}))
	defer target.Close()
	proxyA, _ := startForwardProxy(t)
	proxyB, _ := startForwardProxy(t)
	a, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "A", URL: proxyA.URL})
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "B", URL: proxyB.URL})
	if err != nil {
		t.Fatal(err)
	}
	probe := target.URL
	interval := 30
	threshold := 3
	check := 10
	cooldown := 30
	strategy := ProxyRotateSequential
	timed := true
	if _, err := m.ProxyPoolUpdateSettings(ProxyPoolSettingsPatch{
		ProbeURL: &probe, RotateTimedEnabled: &timed, RotateIntervalSeconds: &interval,
		RotateStrategy: &strategy, HealthFailThreshold: &threshold,
		HealthCheckIntervalSeconds: &check, HealthCooldownSeconds: &cooldown,
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{a.ID, b.ID} {
		if res, err := m.ProxyPoolTestEntry(context.Background(), id, ""); err != nil || !res.OK {
			t.Fatalf("probe %d: %+v err=%v", id, res, err)
		}
	}
	if _, err := m.ProxyPoolActivateEntry(a.ID, ""); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700001000, 0)
	var clockMu sync.Mutex
	current := base
	m.proxyPool.mu.Lock()
	m.proxyPool.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return current
	}
	m.proxyPool.lastRotateAt = base
	m.proxyPool.mu.Unlock()
	if m.maybeAutoRotate() {
		t.Fatal("timed rotation fired before interval elapsed")
	}
	clockMu.Lock()
	current = current.Add(31 * time.Second)
	clockMu.Unlock()
	if !m.maybeAutoRotate() {
		t.Fatal("timed rotation did not fire after interval")
	}
	payload := m.ProxyPoolPayload()
	if payload.ActiveID != b.ID || payload.Switches[len(payload.Switches)-1].Reason != "timed" {
		t.Fatalf("timed rotation wrong: active=%d switches=%+v", payload.ActiveID, payload.Switches)
	}
	// persistence: a fresh pool reads back entries, active id and settings
	reloaded := newProxyPool(m.pg, m.vault)
	if len(reloaded.entries) != 2 || reloaded.activeID != b.ID || !reloaded.settings.RotateTimedEnabled || reloaded.settings.RotateIntervalSeconds != interval {
		t.Fatalf("reload mismatch: %+v active=%d", reloaded.settings, reloaded.activeID)
	}
	// concurrent adds must not lose entries or duplicate ids
	var wg sync.WaitGroup
	rawBefore := len(m.ProxyPoolPayload().Entries)
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: fmt.Sprintf("C%d", i), URL: fmt.Sprintf("http://127.0.0.1:%d", 20000+i)}); err != nil {
				t.Errorf("concurrent add: %v", err)
			}
		}(i)
	}
	wg.Wait()
	payload = m.ProxyPoolPayload()
	if len(payload.Entries) != rawBefore+8 {
		t.Fatalf("concurrent add count = %d, want %d", len(payload.Entries), rawBefore+8)
	}
	seen := map[int64]bool{}
	for _, e := range payload.Entries {
		if seen[e.ID] {
			t.Fatalf("duplicate id %d", e.ID)
		}
		seen[e.ID] = true
	}
}

func TestProxyPoolPausesAndResumesOnlyPoolPausedTasks(t *testing.T) {
	m := newProxyTestManager(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.5"))
	}))
	defer target.Close()
	proxyA, failA := startForwardProxy(t)
	probe := target.URL
	threshold := 1
	cooldown := 60
	check := 10
	if _, err := m.ProxyPoolUpdateSettings(ProxyPoolSettingsPatch{
		ProbeURL: &probe, HealthFailThreshold: &threshold,
		HealthCooldownSeconds: &cooldown, HealthCheckIntervalSeconds: &check,
	}); err != nil {
		t.Fatal(err)
	}
	a, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "A", URL: proxyA.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ProxyPoolActivateEntry(a.ID, ""); err != nil {
		t.Fatal(err)
	}
	if res, err := m.ProxyPoolTestEntry(context.Background(), a.ID, ""); err != nil || !res.OK {
		t.Fatalf("probe A: %+v err=%v", res, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}

	autoTask, err := m.CreateTask("proxy auto pause", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	manualTask, err := m.CreateTask("manual pause", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskPaused(manualTask.ID, true); err != nil {
		t.Fatal(err)
	}
	// make the only enabled entry unhealthy -> all enabled entries cooling
	failA.Store(true)
	if res, err := m.ProxyPoolTestEntry(context.Background(), a.ID, ""); err != nil || res.OK {
		t.Fatalf("expected failed probe A: %+v err=%v", res, err)
	}
	if !m.ProxyPoolUnavailable() {
		t.Fatal("expected pool unavailable")
	}
	s.reconcileProxyPoolTasks()

	autoAfter, _ := m.Task(autoTask.ID)
	if !autoAfter.lifecycleSnapshot().Paused {
		t.Fatal("running task not paused by proxy pool")
	}
	manualAfter, _ := m.Task(manualTask.ID)
	if !manualAfter.lifecycleSnapshot().Paused {
		t.Fatal("manual paused task changed")
	}
	s.proxyPauseMu.Lock()
	s.loadProxyPausedTasksLocked()
	_, trackedAuto := s.proxyPausedTasks[autoTask.ID]
	_, trackedManual := s.proxyPausedTasks[manualTask.ID]
	s.proxyPauseMu.Unlock()
	if !trackedAuto || trackedManual {
		t.Fatalf("tracked set wrong: auto=%v manual=%v", trackedAuto, trackedManual)
	}
	// entry recovers -> only pool-paused task auto-resumes
	failA.Store(false)
	if res, err := m.ProxyPoolTestEntry(context.Background(), a.ID, ""); err != nil || !res.OK {
		t.Fatalf("probe A recovery: %+v err=%v", res, err)
	}
	s.reconcileProxyPoolTasks()
	autoRecovered, _ := m.Task(autoTask.ID)
	if autoRecovered.lifecycleSnapshot().Paused {
		t.Fatal("pool-paused task not auto-resumed")
	}
	manualStill, _ := m.Task(manualTask.ID)
	if !manualStill.lifecycleSnapshot().Paused {
		t.Fatal("manual paused task was auto-resumed")
	}
	s.proxyPauseMu.Lock()
	s.loadProxyPausedTasksLocked()
	_, stillTracked := s.proxyPausedTasks[autoTask.ID]
	s.proxyPauseMu.Unlock()
	if stillTracked {
		t.Fatal("resumed task should leave tracked set")
	}
}

func TestProxyPoolKeepsPausedTaskUntilActiveEntryHealthy(t *testing.T) {
	m := newProxyTestManager(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.6"))
	}))
	defer target.Close()
	proxyA, failA := startForwardProxy(t)
	proxyB, _ := startForwardProxy(t)
	probe := target.URL
	threshold := 1
	cooldown := 60
	check := 10
	if _, err := m.ProxyPoolUpdateSettings(ProxyPoolSettingsPatch{
		ProbeURL: &probe, HealthFailThreshold: &threshold,
		HealthCooldownSeconds: &cooldown, HealthCheckIntervalSeconds: &check,
	}); err != nil {
		t.Fatal(err)
	}
	a, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "A", URL: proxyA.URL})
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: "B", URL: proxyB.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ProxyPoolActivateEntry(a.ID, ""); err != nil {
		t.Fatal(err)
	}
	if res, err := m.ProxyPoolTestEntry(context.Background(), a.ID, ""); err != nil || !res.OK {
		t.Fatalf("probe A: %+v err=%v", res, err)
	}
	if res, err := m.ProxyPoolTestEntry(context.Background(), b.ID, ""); err != nil || !res.OK {
		t.Fatalf("probe B: %+v err=%v", res, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	task, err := m.CreateTask("proxy active recovery", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	failA.Store(true)
	if res, err := m.ProxyPoolTestEntry(context.Background(), a.ID, ""); err != nil || res.OK {
		t.Fatalf("expected failed probe A: %+v err=%v", res, err)
	}
	s.reconcileProxyPoolTasks()
	if taskNow, _ := m.Task(task.ID); !taskNow.lifecycleSnapshot().Paused {
		t.Fatal("task should pause while active A is cooling")
	}
	// B is healthy, but active A is still cooling until rotation or manual switch.
	s.reconcileProxyPoolTasks()
	if taskNow, _ := m.Task(task.ID); !taskNow.lifecycleSnapshot().Paused {
		t.Fatal("task resumed while active A is still cooling")
	}
	if _, err := m.ProxyPoolActivateEntry(b.ID, "manual"); err != nil {
		t.Fatal(err)
	}
	s.reconcileProxyPoolTasks()
	if taskNow, _ := m.Task(task.ID); taskNow.lifecycleSnapshot().Paused {
		t.Fatal("task did not resume after active entry became healthy")
	}
}

func TestProxyPoolHTTPHandlers(t *testing.T) {
	m := newProxyTestManager(t)
	s := &Server{m: m, ctx: context.Background()}
	// Add via handler
	body := bytes.NewBufferString(`{"name":"HTTP","url":"http://u:topsecret@127.0.0.1:18081"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/proxy-pool/entries", body)
	rec := httptest.NewRecorder()
	s.createProxyPoolEntries(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "topsecret") {
		t.Fatalf("create response leaked password: %s", rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	entry, _ := created["entry"].(map[string]any)
	id := int64(entry["id"].(float64))
	// Invalid URL -> 400 and no extra entry
	req = httptest.NewRequest(http.MethodPost, "/api/proxy-pool/entries", bytes.NewBufferString(`{"url":"ftp://x:21"}`))
	rec = httptest.NewRecorder()
	s.createProxyPoolEntries(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid url status = %d", rec.Code)
	}
	// Invalid settings -> 400
	req = httptest.NewRequest(http.MethodPut, "/api/proxy-pool/settings", bytes.NewBufferString(`{"health_fail_threshold":0}`))
	rec = httptest.NewRecorder()
	s.putProxyPoolSettings(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings status = %d", rec.Code)
	}
	// Activate & update & delete
	req = httptest.NewRequest(http.MethodPost, "/api/proxy-pool/entries/1/activate", nil)
	req.SetPathValue("id", fmt.Sprintf("%d", id))
	rec = httptest.NewRecorder()
	s.activateProxyPoolEntry(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "topsecret") {
		t.Fatalf("activate status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/proxy-pool/entries/1", nil)
	req.SetPathValue("id", fmt.Sprintf("%d", id))
	rec = httptest.NewRecorder()
	s.deleteProxyPoolEntry(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Batch import returns per-item results
	batch := `{"entries":[{"name":"ok","url":"http://127.0.0.1:18082"},{"name":"bad","url":"ftp://bad"}]}`
	req = httptest.NewRequest(http.MethodPost, "/api/proxy-pool/entries", bytes.NewBufferString(batch))
	rec = httptest.NewRecorder()
	s.createProxyPoolEntries(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	var batchOut struct {
		Results []ProxyPoolImportResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &batchOut); err != nil {
		t.Fatal(err)
	}
	if len(batchOut.Results) != 2 || !batchOut.Results[0].OK || batchOut.Results[1].OK || batchOut.Results[1].Error == "" {
		t.Fatalf("batch results wrong: %+v", batchOut.Results)
	}
}

func TestProxyPoolSanitizeProxyErrorKeepsDiagnosticText(t *testing.T) {
	raw := "http://user:a@127.0.0.1:19001"
	err := fmt.Errorf(`dial tcp 127.0.0.1:19001: connect for "%s": refused`, raw)
	got := sanitizeProxyError(err, raw)
	if strings.Contains(got, "user:a") || strings.Contains(got, raw) {
		t.Fatalf("credentials not removed: %q", got)
	}
	if !strings.Contains(got, "dial tcp 127.0.0.1:19001") || !strings.Contains(got, "refused") {
		t.Fatalf("diagnostic text was corrupted: %q", got)
	}
}

func TestProxyPoolHTTPPayloadArraysAreNeverNull(t *testing.T) {
	m := newProxyTestManager(t)
	s := &Server{m: m, ctx: context.Background()}
	req := httptest.NewRequest(http.MethodGet, "/api/proxy-pool", nil)
	rec := httptest.NewRecorder()
	s.getProxyPool(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"entries", "switches", "paused_task_ids"} {
		if got := strings.TrimSpace(string(raw[key])); got != "[]" {
			t.Fatalf("%s = %s, want []", key, got)
		}
	}
}
