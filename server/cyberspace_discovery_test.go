package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

func newCyberspaceTestServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	s := newAdmissionTestServer(m, nil)
	t.Cleanup(func() {
		stopAllServerTasks(s, m)
		_ = m.Close()
	})
	return s, m.PG()
}

func newCyberspaceTask(t *testing.T, m *Manager, pg *db.DB, name, root string) *Task {
	t.Helper()
	task, err := m.CreateTask(name, "passive scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if root != "" {
		if _, err := pg.Assets().AddAgentScope(taskID, "root_domain", root, "test", "manual"); err != nil {
			t.Fatal(err)
		}
	}
	return task
}

func callCyberspace(t *testing.T, handler func(http.ResponseWriter, *http.Request), body string, path map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	method := http.MethodPost
	if body == "" {
		method = http.MethodGet
	}
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	for key, value := range path {
		r.SetPathValue(key, value)
	}
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

type cyberspaceSearchResponse struct {
	Provider     string                       `json:"provider"`
	Query        string                       `json:"query"`
	Fetched      int                          `json:"fetched"`
	Saved        int                          `json:"saved"`
	AutoAccepted int                          `json:"auto_accepted"`
	Pending      int                          `json:"pending"`
	Candidates   []db.TaskCyberspaceCandidate `json:"candidates"`
}

func decodeCyberspaceBody[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", w.Body.String(), err)
	}
	return out
}

func countSQL(t *testing.T, pg *db.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func cyberspaceTaskID(t *testing.T, task *Task) int64 {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCyberspaceFOFASearchIngestsWhitelistedFields(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "fofa passive", "example.test")
	taskID := cyberspaceTaskID(t, task)
	if _, err := pg.Assets().AddAgentScope(taskID, "cidr", "203.0.113.0/24", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/search/all" {
			t.Errorf("unexpected FOFA path: %s", r.URL.Path)
		}
		if !strings.Contains(r.URL.Query().Get("fields"), "host") || !strings.Contains(r.URL.Query().Get("fields"), "cname") {
			t.Errorf("FOFA fields = %q", r.URL.Query().Get("fields"))
		}
		decoded, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("qbase64"))
		if !strings.Contains(string(decoded), "example.test") {
			t.Errorf("qbase64 = %q", string(decoded))
		}
		fmt.Fprint(w, `{"error":false,"results":[[`+
			`"https://app.example.test:443","203.0.113.7","443","https","Example App","nginx","app.example.test",`+
			`"CN=*.example.test","AS64500","Example Org","ICP-1","2025-01-02 03:04:05","",`+
			`"SECRET-UNKNOWN-FIELD"]]}`)
	}))
	defer provider.Close()
	s.cyberspace = config.CyberspaceSettings{FOFA: config.CyberspaceProviderSettings{
		BaseURL: provider.URL, Key: "test-key", Timeout: 5 * time.Second,
	}}

	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("search status = %d body=%s", w.Code, w.Body.String())
	}
	response := decodeCyberspaceBody[cyberspaceSearchResponse](t, w)
	if response.Saved != 1 || response.AutoAccepted != 1 || response.Pending != 0 || len(response.Candidates) != 1 {
		t.Fatalf("search response = %+v", response)
	}
	candidate := response.Candidates[0]
	if candidate.Source != "fofa" || candidate.Target != "app.example.test" || candidate.Kind != "service" ||
		candidate.RootDomain != "example.test" || candidate.IP != "203.0.113.7" || candidate.Port == nil || *candidate.Port != 443 {
		t.Fatalf("candidate = %+v", candidate)
	}
	evidence := string(candidate.OwnershipEvidence)
	if strings.Contains(evidence, "SECRET-UNKNOWN-FIELD") || strings.Contains(evidence, "test-key") {
		t.Fatalf("unknown or secret fields were stored: %s", evidence)
	}
	var ownership map[string]any
	if err := json.Unmarshal(candidate.OwnershipEvidence, &ownership); err != nil {
		t.Fatal(err)
	}
	if ownership["org"] != "Example Org" || ownership["asn"] != "AS64500" || ownership["certificate"] != "CN=*.example.test" {
		t.Fatalf("ownership evidence = %v", ownership)
	}
	if !strings.Contains(candidate.Reason, "仅候选") || !strings.Contains(candidate.Reason, "未创建资产") {
		t.Fatalf("auto acceptance reason = %q", candidate.Reason)
	}
	if !strings.Contains(candidate.Service, "Example App") || !strings.Contains(candidate.Service, "nginx") {
		t.Fatalf("service summary = %q", candidate.Service)
	}
	var dns map[string]any
	if err := json.Unmarshal(candidate.DNSEvidence, &dns); err != nil {
		t.Fatal(err)
	}
	if dns["domain"] != "app.example.test" || dns["cdn"] != false {
		t.Fatalf("dns evidence = %v", dns)
	}
	if countSQL(t, pg, `SELECT count(*) FROM task_cyberspace_candidates WHERE task_id=$1 AND status='auto_accepted'`, taskID) != 1 {
		t.Fatal("candidate was not persisted")
	}

	// An empty query uses task scope only.
	requests := 0
	defaultProvider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		decoded, _ := base64.StdEncoding.DecodeString(r.URL.Query().Get("qbase64"))
		if !strings.Contains(string(decoded), `domain="example.test"`) {
			t.Errorf("default query = %q", string(decoded))
		}
		fmt.Fprint(w, `{"error":false,"results":[]}`)
	}))
	defer defaultProvider.Close()
	s.cyberspace.FOFA.BaseURL = defaultProvider.URL
	w = callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa"}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK || requests != 1 {
		t.Fatalf("default query status=%d requests=%d body=%s", w.Code, requests, w.Body.String())
	}
}

func TestCyberspaceShodanCDNAndCNAMERemainPending(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "passive edges", "example.test")
	taskID := cyberspaceTaskID(t, task)
	if _, err := pg.Assets().AddAgentScope(taskID, "cidr", "203.0.113.0/24", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	shodan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/shodan/host/search" {
			t.Errorf("unexpected Shodan path: %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"matches":[{
			"ip_str":"203.0.113.9","port":443,"hostnames":["edge.example.test"],"domains":["example.test"],
			"org":"Cloudflare, Inc.","isp":"Cloudflare","asn":"AS13335","product":"nginx","version":"1.25",
			"transport":"tcp","timestamp":"2025-01-02T03:04:05.000000","http":{"title":"Edge","server":"cloudflare"},
			"ssl":{"cert":{"subject":{"CN":"*.example.test"},"issuer":{"O":"Cloudflare, Inc."}}},
			"location":{"country_name":"United States"},
			"data":"SECRET-BANNER"
		}]}`)
	}))
	defer shodan.Close()
	s.cyberspace.Shodan = config.CyberspaceProviderSettings{BaseURL: shodan.URL, Key: "shodan-key", Timeout: 5 * time.Second}

	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"shodan","query":"hostname:*.example.test"}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("shodan search status = %d body=%s", w.Code, w.Body.String())
	}
	response := decodeCyberspaceBody[cyberspaceSearchResponse](t, w)
	if len(response.Candidates) != 1 {
		t.Fatalf("shodan candidates = %+v", response.Candidates)
	}
	cdn := response.Candidates[0]
	if cdn.Kind != "related_ip" || cdn.Status != "pending" || !strings.Contains(cdn.Reason, "CDN/WAF") {
		t.Fatalf("CDN candidate = %+v", cdn)
	}
	if strings.Contains(string(cdn.OwnershipEvidence), "SECRET-BANNER") {
		t.Fatalf("raw banner was stored: %s", cdn.OwnershipEvidence)
	}

	fofa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"error":false,"results":[[`+
			`"https://app.example.test:443","203.0.113.7","443","https","App","nginx","app.example.test",`+
			`"CN=*.example.test","AS64500","Example Org","","2025-01-02 03:04:05","edge.other-cdn.test"]]}`)
	}))
	defer fofa.Close()
	s.cyberspace.FOFA = config.CyberspaceProviderSettings{BaseURL: fofa.URL, Key: "fofa-key", Timeout: 5 * time.Second}
	w = callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("fofa search status = %d body=%s", w.Code, w.Body.String())
	}
	response = decodeCyberspaceBody[cyberspaceSearchResponse](t, w)
	if len(response.Candidates) != 1 || response.Candidates[0].Status != "pending" ||
		!strings.Contains(response.Candidates[0].Reason, "CNAME") {
		t.Fatalf("CNAME candidate = %+v", response.Candidates)
	}
}

func TestCyberspaceUnconfiguredKeyDoesNotReachNetwork(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "unconfigured passive", "example.test")
	var requests atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{"error":false,"results":[]}`)
	}))
	defer provider.Close()
	s.cyberspace = config.CyberspaceSettings{FOFA: config.CyberspaceProviderSettings{BaseURL: provider.URL, Key: ""}}

	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "cyberspace.fofa.key") {
		t.Fatalf("unconfigured response = %d %s", w.Code, w.Body.String())
	}
	if requests.Load() != 0 {
		t.Fatal("unconfigured provider was contacted")
	}
}

func TestCyberspaceCrossRootStaysPendingWithoutAssetsOrIntents(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cross root passive", "example.test")
	taskID := cyberspaceTaskID(t, task)
	assetsBefore := countSQL(t, pg, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, taskID)
	intentsBefore := countSQL(t, pg, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"error":false,"results":[[`+
			`"https://app.other.test:443","198.51.100.5","443","https","Other","nginx","app.other.test",`+
			`"CN=app.other.test","AS64501","Other Org","","2025-01-02 03:04:05",""]]}`)
	}))
	defer provider.Close()
	s.cyberspace = config.CyberspaceSettings{FOFA: config.CyberspaceProviderSettings{BaseURL: provider.URL, Key: "k", Timeout: 5 * time.Second}}

	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"other.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("search status = %d body=%s", w.Code, w.Body.String())
	}
	response := decodeCyberspaceBody[cyberspaceSearchResponse](t, w)
	if len(response.Candidates) != 1 || response.Candidates[0].Status != "pending" ||
		!strings.Contains(response.Candidates[0].Reason, "跨根域") {
		t.Fatalf("cross-root candidate = %+v", response.Candidates)
	}
	if assetsBefore != countSQL(t, pg, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, taskID) {
		t.Fatal("candidate created an asset")
	}
	if intentsBefore != countSQL(t, pg, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID) {
		t.Fatal("candidate created an intent")
	}
}

func TestCyberspaceApproveRejectOnlyChangeCandidateStatus(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "decision passive", "example.test")
	taskID := cyberspaceTaskID(t, task)
	if err := pg.SetTaskAuthorizedCIDRs(taskID, []string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"error":false,"results":[[`+
			`"https://app.other.test:443","198.51.100.5","443","https","Other","nginx","app.other.test",`+
			`"","","","","2025-01-02 03:04:05",""]]}`)
	}))
	defer provider.Close()
	s.cyberspace = config.CyberspaceSettings{FOFA: config.CyberspaceProviderSettings{BaseURL: provider.URL, Key: "k", Timeout: 5 * time.Second}}
	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"other.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("search status = %d body=%s", w.Code, w.Body.String())
	}
	candidateID := decodeCyberspaceBody[cyberspaceSearchResponse](t, w).Candidates[0].ID

	assetsBefore := countSQL(t, pg, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, taskID)
	scopeBefore := countSQL(t, pg, `SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID)
	cidrsBefore := countSQL(t, pg, `SELECT count(*) FROM task_authorized_cidrs WHERE task_id=$1`, taskID)
	intentsBefore := countSQL(t, pg, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID)

	path := map[string]string{"id": task.ID, "candidate_id": strconv.FormatInt(candidateID, 10)}
	w = callCyberspace(t, s.cyberspaceApproveCandidate, `{"reason":"人工确认","operator":"tester"}`, path)
	if w.Code != http.StatusOK {
		t.Fatalf("approve status = %d body=%s", w.Code, w.Body.String())
	}
	approved := decodeCyberspaceBody[db.TaskCyberspaceCandidate](t, w)
	if approved.Status != "approved" || !strings.Contains(approved.Reason, "tester") || !strings.Contains(approved.Reason, "人工确认") {
		t.Fatalf("approved candidate = %+v", approved)
	}

	// Another task cannot read or decide this candidate.
	other := newCyberspaceTask(t, s.m, pg, "other decision passive", "other.test")
	w = callCyberspace(t, s.cyberspaceListCandidates, "",
		map[string]string{"id": other.ID})
	otherPage := decodeCyberspaceBody[struct {
		Total int `json:"total"`
	}](t, w)
	if w.Code != http.StatusOK || otherPage.Total != 0 {
		t.Fatalf("other task candidates = %d %s", w.Code, w.Body.String())
	}
	w = callCyberspace(t, s.cyberspaceApproveCandidate, `{"reason":"wrong task"}`,
		map[string]string{"id": other.ID, "candidate_id": strconv.FormatInt(candidateID, 10)})
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-task approve status = %d body=%s", w.Code, w.Body.String())
	}

	w = callCyberspace(t, s.cyberspaceRejectCandidate, `{"reason":"重复候选"}`, path)
	if w.Code != http.StatusOK {
		t.Fatalf("reject status = %d body=%s", w.Code, w.Body.String())
	}
	rejected := decodeCyberspaceBody[db.TaskCyberspaceCandidate](t, w)
	if rejected.Status != "rejected" || !strings.Contains(rejected.Reason, "重复候选") {
		t.Fatalf("rejected candidate = %+v", rejected)
	}

	if assetsBefore != countSQL(t, pg, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, taskID) ||
		scopeBefore != countSQL(t, pg, `SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID) ||
		cidrsBefore != countSQL(t, pg, `SELECT count(*) FROM task_authorized_cidrs WHERE task_id=$1`, taskID) ||
		intentsBefore != countSQL(t, pg, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID) {
		t.Fatal("approve/reject changed assets, scope, authorized CIDRs or intents")
	}
}

func TestCyberspaceProviderFailureDoesNotAffectTask(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "provider failure passive", "example.test")
	rate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer rate.Close()
	s.cyberspace = config.CyberspaceSettings{FOFA: config.CyberspaceProviderSettings{BaseURL: rate.URL, Key: "k", Timeout: time.Second}}
	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit status = %d body=%s", w.Code, w.Body.String())
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		fmt.Fprint(w, `{"error":false,"results":[]}`)
	}))
	defer slow.Close()
	s.cyberspace.FOFA = config.CyberspaceProviderSettings{BaseURL: slow.URL, Key: "k", Timeout: 40 * time.Millisecond}
	w = callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("timeout status = %d body=%s", w.Code, w.Body.String())
	}

	// The task remains loaded and its scope remains readable and unchanged.
	taskNow, ok := s.m.Task(task.ID)
	if !ok || taskNow.ID != task.ID {
		t.Fatal("provider failure removed the task")
	}
	w = callCyberspace(t, s.cyberspaceListCandidates, "",
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("candidate list after provider failure = %d %s", w.Code, w.Body.String())
	}
	page := decodeCyberspaceBody[struct {
		Total int `json:"total"`
	}](t, w)
	if page.Total != 0 {
		t.Fatalf("provider failure persisted candidates: %+v", page)
	}
}
