package server

import (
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

func configureCyberMap(s *Server, baseURL, token string, timeout time.Duration) {
	s.setCyberMapSettings(config.CyberMapSettings{BaseURL: baseURL, Token: token, Timeout: timeout})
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

type cyberMapRequestCapture struct {
	Method      string
	Path        string
	Auth        string
	ContentType string
	Body        struct {
		Query  string   `json:"query"`
		Fields []string `json:"fields"`
		Size   int      `json:"size"`
		Page   int      `json:"page"`
		Full   bool     `json:"full"`
	}
}

func captureCyberMapRequest(t *testing.T, r *http.Request) cyberMapRequestCapture {
	t.Helper()
	var out cyberMapRequestCapture
	out.Method = r.Method
	out.Path = r.URL.Path
	out.Auth = r.Header.Get("Authorization")
	out.ContentType = r.Header.Get("Content-Type")
	if err := json.NewDecoder(r.Body).Decode(&out.Body); err != nil {
		t.Fatalf("decode CyberMap request: %v", err)
	}
	return out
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

func TestCyberspaceStatusReportsCyberMapWithoutToken(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cybermap status", "example.test")
	configureCyberMap(s, "http://cybermap.internal:8000", "secret-token", 5*time.Second)

	w := callCyberspace(t, s.cyberspaceStatus, "", map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "secret-token") {
		t.Fatalf("status leaked token: %s", w.Body.String())
	}
	var payload struct {
		Configured bool   `json:"configured"`
		BaseURL    string `json:"base_url"`
		Providers  map[string]struct {
			Configured bool   `json:"configured"`
			BaseURL    string `json:"base_url"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Configured || payload.BaseURL != "http://cybermap.internal:8000" {
		t.Fatalf("status payload = %+v", payload)
	}
	for _, engine := range []string{"fofa", "shodan", "hunter", "daydaymap", "censys"} {
		item, ok := payload.Providers[engine]
		if !ok || !item.Configured || item.BaseURL != payload.BaseURL {
			t.Fatalf("provider %s status = %+v ok=%v", engine, item, ok)
		}
	}

	configureCyberMap(s, "", "", 0)
	w = callCyberspace(t, s.cyberspaceStatus, "", map[string]string{"id": task.ID})
	payload.BaseURL = ""
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Configured {
		t.Fatalf("empty config reported configured: %s", w.Body.String())
	}
}

func TestCyberspaceFiveEnginesUseCyberMapPathsAndParseSearchPage(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	paths := map[string]string{
		"fofa":      "/v1/search",
		"shodan":    "/v1/shodan/search",
		"hunter":    "/v1/hunter/search",
		"daydaymap": "/v1/daydaymap/search",
		"censys":    "/v1/censys/search",
	}
	for _, engine := range []string{"fofa", "shodan", "hunter", "daydaymap", "censys"} {
		t.Run(engine, func(t *testing.T) {
			task := newCyberspaceTask(t, s.m, pg, "cybermap "+engine, "example.test")
			taskID := cyberspaceTaskID(t, task)
			if _, err := pg.Assets().AddAgentScope(taskID, "cidr", "203.0.113.0/24", "test", "manual"); err != nil {
				t.Fatal(err)
			}
			var capture cyberMapRequestCapture
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capture = captureCyberMapRequest(t, r)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"records": []any{map[string]any{"values": map[string]any{
						"host":      "https://app.example.test:443",
						"ip":        "203.0.113.7",
						"port":      443,
						"protocol":  "https",
						"title":     "Example App",
						"domain":    "example.test",
						"server":    "nginx",
						"org":       "Example Org",
						"asn":       "AS64500",
						"cert":      "CN=*.example.test",
						"timestamp": "2025-01-02T03:04:05",
					}}},
					"fields":      []string{"host", "ip", "port"},
					"total":       1,
					"next_cursor": "opaque",
					"page":        1,
					"consumed":    1,
					"query":       "domain=\"example.test\"",
					"metadata":    map[string]any{"engine": engine},
				})
			}))
			defer server.Close()
			configureCyberMap(s, server.URL, "secret-token", 5*time.Second)

			query := `domain="example.test"`
			if engine == "censys" {
				query = `ip="203.0.113.7"`
			}
			w := callCyberspace(t, s.cyberspaceSearch,
				fmt.Sprintf(`{"provider":%q,"query":%q}`, engine, query),
				map[string]string{"id": task.ID})
			if w.Code != http.StatusOK {
				t.Fatalf("search status = %d body=%s", w.Code, w.Body.String())
			}
			if capture.Method != http.MethodPost || capture.Path != paths[engine] {
				t.Fatalf("request = %s %s, want POST %s", capture.Method, capture.Path, paths[engine])
			}
			if capture.Auth != "Bearer secret-token" || !strings.Contains(capture.ContentType, "application/json") {
				t.Fatalf("headers auth=%q content-type=%q", capture.Auth, capture.ContentType)
			}
			if capture.Body.Query != query || capture.Body.Size != 20 || capture.Body.Page != 1 || capture.Body.Full {
				t.Fatalf("request body = %+v", capture.Body)
			}
			hasField := func(name string) bool {
				for _, field := range capture.Body.Fields {
					if field == name {
						return true
					}
				}
				return false
			}
			if !hasField("host") || !hasField("ip") || !hasField("port") {
				t.Fatalf("engine fields = %v", capture.Body.Fields)
			}
			response := decodeCyberspaceBody[cyberspaceSearchResponse](t, w)
			if response.Provider != engine || response.Saved != 1 || response.AutoAccepted != 1 || len(response.Candidates) != 1 {
				t.Fatalf("search response = %+v", response)
			}
			candidate := response.Candidates[0]
			if candidate.Source != engine || candidate.Target != "app.example.test" || candidate.Kind != "service" ||
				candidate.RootDomain != "example.test" || candidate.IP != "203.0.113.7" ||
				candidate.Port == nil || *candidate.Port != 443 || candidate.ProviderUpdatedAt == nil {
				t.Fatalf("candidate = %+v", candidate)
			}
			if !strings.Contains(candidate.Service, "Example App") || !strings.Contains(candidate.Service, "nginx") {
				t.Fatalf("service summary = %q", candidate.Service)
			}
			var ownership map[string]any
			if err := json.Unmarshal(candidate.OwnershipEvidence, &ownership); err != nil {
				t.Fatal(err)
			}
			if ownership["org"] != "Example Org" || ownership["asn"] != "AS64500" || ownership["certificate"] != "CN=*.example.test" {
				t.Fatalf("ownership evidence = %v", ownership)
			}
			var dns map[string]any
			if err := json.Unmarshal(candidate.DNSEvidence, &dns); err != nil {
				t.Fatal(err)
			}
			if dns["domain"] != "app.example.test" || dns["cdn"] != false {
				t.Fatalf("dns evidence = %v", dns)
			}
			var auditProvider, auditStatus string
			if err := pg.QueryRow(`SELECT provider, status FROM task_cyberspace_queries
WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID).Scan(&auditProvider, &auditStatus); err != nil {
				t.Fatal(err)
			}
			if auditProvider != engine || auditStatus != "success" {
				t.Fatalf("audit = %s/%s", auditProvider, auditStatus)
			}
		})
	}
}

func TestCyberspaceDefaultQueriesAndEmptyResults(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	for _, engine := range []string{"fofa", "shodan", "hunter", "daydaymap", "censys"} {
		t.Run(engine, func(t *testing.T) {
			task := newCyberspaceTask(t, s.m, pg, "default query "+engine, "example.test")
			taskID := cyberspaceTaskID(t, task)
			if _, err := pg.Assets().AddAgentScope(taskID, "ip", "203.0.113.9", "test", "manual"); err != nil {
				t.Fatal(err)
			}
			var capture cyberMapRequestCapture
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capture = captureCyberMapRequest(t, r)
				_, _ = w.Write([]byte(`{"records":[],"fields":["host"],"total":0,"page":1,"query":""}`))
			}))
			defer server.Close()
			configureCyberMap(s, server.URL, "token", 5*time.Second)

			w := callCyberspace(t, s.cyberspaceSearch, fmt.Sprintf(`{"provider":%q}`, engine),
				map[string]string{"id": task.ID})
			if w.Code != http.StatusOK {
				t.Fatalf("default query status = %d body=%s", w.Code, w.Body.String())
			}
			response := decodeCyberspaceBody[cyberspaceSearchResponse](t, w)
			if response.Fetched != 0 || response.Saved != 0 || len(response.Candidates) != 0 {
				t.Fatalf("empty search response = %+v", response)
			}
			switch engine {
			case "fofa", "hunter", "daydaymap":
				if !strings.Contains(capture.Body.Query, `domain="example.test"`) {
					t.Fatalf("default query = %q", capture.Body.Query)
				}
			case "shodan":
				if !strings.Contains(capture.Body.Query, "hostname:*.example.test") {
					t.Fatalf("default query = %q", capture.Body.Query)
				}
			case "censys":
				if capture.Body.Query != `ip="203.0.113.9"` {
					t.Fatalf("default query = %q", capture.Body.Query)
				}
			}
		})
	}
}

func TestCyberspaceCensysRequiresIP(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "censys ip only", "example.test")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"records":[],"fields":["host"],"query":""}`))
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "token", 5*time.Second)

	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"censys"}`, map[string]string{"id": task.ID})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "IP") {
		t.Fatalf("no-IP censys = %d %s", w.Code, w.Body.String())
	}
	w = callCyberspace(t, s.cyberspaceSearch, `{"provider":"censys","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "IP") {
		t.Fatalf("non-IP censys = %d %s", w.Code, w.Body.String())
	}
	if requests.Load() != 0 {
		t.Fatalf("censys invalid query reached CyberMap %d times", requests.Load())
	}
}

func TestCyberspaceScopeDispositionCDNAndCNAME(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "disposition passive", "example.test")
	taskID := cyberspaceTaskID(t, task)
	if _, err := pg.Assets().AddAgentScope(taskID, "cidr", "203.0.113.0/24", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"records": []any{
				map[string]any{"values": map[string]any{
					"host": "edge.example.test", "ip": "203.0.113.9", "port": 443,
					"org": "Cloudflare, Inc.", "server": "cloudflare", "domain": "example.test",
				}},
				map[string]any{"values": map[string]any{
					"host": "app.example.test", "ip": "203.0.113.7", "port": 443,
					"cname": "edge.other-cdn.test", "org": "Example Org", "domain": "example.test",
				}},
				map[string]any{"values": map[string]any{
					"host": "other.other.test", "ip": "198.51.100.5", "port": 443,
					"org": "Other Org", "domain": "other.test",
				}},
				map[string]any{"values": map[string]any{
					"host": "203.0.113.20", "ip": "203.0.113.20", "port": 80,
				}},
			},
			"fields": []string{"host", "ip", "port"},
			"query":  `domain="example.test"`,
		})
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "token", 5*time.Second)

	assetsBefore := countSQL(t, pg, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, taskID)
	intentsBefore := countSQL(t, pg, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID)
	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("search status = %d body=%s", w.Code, w.Body.String())
	}
	response := decodeCyberspaceBody[cyberspaceSearchResponse](t, w)
	if len(response.Candidates) != 4 {
		t.Fatalf("candidates = %+v", response.Candidates)
	}
	byTarget := map[string]db.TaskCyberspaceCandidate{}
	for _, candidate := range response.Candidates {
		byTarget[candidate.Target] = candidate
	}
	cdn := byTarget["edge.example.test"]
	if cdn.Kind != "related_ip" || cdn.Status != "pending" || !strings.Contains(cdn.Reason, "CDN/WAF") {
		t.Fatalf("CDN candidate = %+v", cdn)
	}
	cname := byTarget["app.example.test"]
	if cname.Status != "pending" || !strings.Contains(cname.Reason, "CNAME") {
		t.Fatalf("CNAME candidate = %+v", cname)
	}
	crossRoot := byTarget["other.other.test"]
	if crossRoot.Status != "pending" || !strings.Contains(crossRoot.Reason, "跨根域") {
		t.Fatalf("cross-root candidate = %+v", crossRoot)
	}
	direct := byTarget["203.0.113.20"]
	if direct.Kind != "ip" || direct.Status != "auto_accepted" || !strings.Contains(direct.Reason, "仅候选") {
		t.Fatalf("direct candidate = %+v", direct)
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
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"records": []any{map[string]any{"values": map[string]any{
				"host": "app.other.test", "ip": "198.51.100.5", "port": 443,
				"title": "Other", "server": "nginx", "domain": "other.test",
			}}},
			"fields": []string{"host", "ip", "port"},
			"query":  `domain="other.test"`,
		})
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "token", 5*time.Second)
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
	w = callCyberspace(t, s.cyberspaceListCandidates, "", map[string]string{"id": other.ID})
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

	w = callCyberspace(t, s.cyberspaceRejectCandidate, `{"reason":""}`, path)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("reject without reason status = %d body=%s", w.Code, w.Body.String())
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

func TestCyberspaceFOFAFieldPermissionFallsBackToBaseFields(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cybermap fofa field fallback", "example.test")

	var calls atomic.Int32
	var secondFields []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body cyberMapSearchPayload
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		calls.Add(1)
		for _, field := range body.Fields {
			if field == "cname" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"code":"permission_denied","message":"820001 字段权限不足"}}`))
				return
			}
		}
		secondFields = append([]string(nil), body.Fields...)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"records": []any{map[string]any{"values": map[string]any{
				"host": "app.example.test", "ip": "203.0.113.8", "port": 443, "protocol": "https",
			}}},
			"fields": body.Fields,
			"page":   1,
		})
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "secret-token", 5*time.Second)

	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa"}`, map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("search status = %d body=%s", w.Code, w.Body.String())
	}
	if calls.Load() != 2 {
		t.Fatalf("CyberMap calls = %d, want 2", calls.Load())
	}
	for _, field := range secondFields {
		if field == "cname" {
			t.Fatalf("fallback request still requested cname: %v", secondFields)
		}
	}
}

func TestCyberspaceCyberMapErrorMappingAndAudit(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cybermap errors", "example.test")
	taskID := cyberspaceTaskID(t, task)

	cases := []struct {
		name        string
		status      int
		body        string
		delay       bool
		closed      bool
		wantCode    int
		wantMessage string
		wantAudit   string
	}{
		{name: "unauthorized", status: http.StatusUnauthorized, body: `{"detail":"Bearer token required"}`, wantCode: http.StatusBadGateway, wantMessage: "认证失败", wantAudit: "error"},
		{name: "forbidden", status: http.StatusForbidden, body: `{"detail":"forbidden"}`, wantCode: http.StatusBadGateway, wantMessage: "认证失败", wantAudit: "error"},
		{name: "rate limited status", status: http.StatusTooManyRequests, body: `{"detail":"slow down"}`, wantCode: http.StatusTooManyRequests, wantMessage: "限流", wantAudit: "rate_limited"},
		{name: "rate limited code", status: http.StatusBadRequest, body: `{"error":{"code":"rate_limited","message":"too fast"}}`, wantCode: http.StatusTooManyRequests, wantMessage: "限流", wantAudit: "rate_limited"},
		{name: "quota exhausted", status: http.StatusBadRequest, body: `{"error":{"code":"quota_exhausted","message":"no credits"}}`, wantCode: http.StatusPaymentRequired, wantMessage: "额度已耗尽", wantAudit: "quota_exhausted"},
		{name: "invalid query", status: http.StatusBadRequest, body: `{"error":{"code":"invalid_query","message":"bad syntax"}}`, wantCode: http.StatusBadRequest, wantMessage: "bad syntax", wantAudit: "error"},
		{name: "non json", status: http.StatusOK, body: `<html>not json</html>`, wantCode: http.StatusBadGateway, wantMessage: "格式错误", wantAudit: "error"},
		{name: "json array", status: http.StatusOK, body: `[]`, wantCode: http.StatusBadGateway, wantMessage: "格式错误", wantAudit: "error"},
		{name: "bad records", status: http.StatusOK, body: `{"records":[{"values":"bad"}]}`, wantCode: http.StatusBadGateway, wantMessage: "格式错误", wantAudit: "error"},
		{name: "timeout", delay: true, wantCode: http.StatusGatewayTimeout, wantMessage: "超时", wantAudit: "timeout"},
		{name: "network", closed: true, wantCode: http.StatusBadGateway, wantMessage: "网络请求失败", wantAudit: "error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			baseURL := "http://127.0.0.1:1"
			timeout := 5 * time.Second
			if !tc.closed {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != "Bearer secret-token" {
						t.Errorf("authorization = %q", r.Header.Get("Authorization"))
					}
					if tc.delay {
						select {
						case <-r.Context().Done():
							return
						case <-time.After(300 * time.Millisecond):
						}
						_, _ = w.Write([]byte(`{"records":[]}`))
						return
					}
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer server.Close()
				baseURL = server.URL
				if tc.delay {
					timeout = 40 * time.Millisecond
				}
			}
			configureCyberMap(s, baseURL, "secret-token", timeout)
			w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
				map[string]string{"id": task.ID})
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d body=%s", w.Code, tc.wantCode, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), tc.wantMessage) {
				t.Fatalf("body = %s, want %q", w.Body.String(), tc.wantMessage)
			}
			if strings.Contains(w.Body.String(), "secret-token") {
				t.Fatalf("response leaked token: %s", w.Body.String())
			}
			var auditStatus, auditError string
			if err := pg.QueryRow(`SELECT status, error FROM task_cyberspace_queries
WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID).Scan(&auditStatus, &auditError); err != nil {
				t.Fatal(err)
			}
			if auditStatus != tc.wantAudit || auditError == "" {
				t.Fatalf("audit = %q/%q, want %q with error", auditStatus, auditError, tc.wantAudit)
			}
			if countSQL(t, pg, `SELECT count(*) FROM task_cyberspace_candidates WHERE task_id=$1`, taskID) != 0 {
				t.Fatal("failed search persisted candidates")
			}
		})
	}
}

func TestCyberspaceUnconfiguredDoesNotReachNetwork(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "unconfigured cybermap", "example.test")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"records":[]}`))
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "", 5*time.Second)
	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "cybermap.base_url") ||
		!strings.Contains(w.Body.String(), "cybermap.token") {
		t.Fatalf("unconfigured response = %d %s", w.Code, w.Body.String())
	}
	if requests.Load() != 0 {
		t.Fatal("unconfigured CyberMap was contacted")
	}
}

func TestCyberspaceRequestValidation(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cybermap validation", "example.test")
	configureCyberMap(s, "http://127.0.0.1:1", "token", 5*time.Second)
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "invalid provider", body: `{"provider":"unknown","query":"x"}`},
		{name: "page too large", body: `{"provider":"fofa","query":"x","page":1001}`},
		{name: "query too long", body: fmt.Sprintf(`{"provider":"fofa","query":%q}`, strings.Repeat("a", cyberspaceMaxQueryBytes+1))},
		{name: "control char", body: `{"provider":"fofa","query":"a\nb"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := callCyberspace(t, s.cyberspaceSearch, tc.body, map[string]string{"id": task.ID})
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
