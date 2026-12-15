package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestCyberMapMetadataIdentifierSanitizesTokenAndBounds(t *testing.T) {
	const token = "secret-token"
	source := cyberMapSearchSourceFromMetadata(map[string]any{
		"JOB_ID":     " job-\n" + token + "-" + strings.Repeat("x", 200),
		"Request_Id": "12345",
		"engine":     "fofa",
	}, token)
	if strings.Contains(source.ProviderJobID, token) || strings.Contains(source.ProviderJobID, "\n") {
		t.Fatalf("provider job id was not sanitized: %q", source.ProviderJobID)
	}
	if len([]rune(source.ProviderJobID)) != cyberspaceMaxProviderIDRunes {
		t.Fatalf("provider job id length=%d want %d", len([]rune(source.ProviderJobID)), cyberspaceMaxProviderIDRunes)
	}
	if source.ProviderRequestID != "12345" {
		t.Fatalf("provider request id = %q", source.ProviderRequestID)
	}
	empty := cyberMapSearchSourceFromMetadata(map[string]any{"job_id": "", "other": "ignored"}, token)
	if empty.ProviderJobID != "" || empty.ProviderRequestID != "" {
		t.Fatalf("empty/missing metadata = %+v", empty)
	}
}

func TestCyberspaceSearchLinksQueryAndUpdatesSourceKeepingDecision(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cybermap source link", "example.test")
	taskID := cyberspaceTaskID(t, task)
	if _, err := pg.Assets().AddAgentScope(taskID, "ip", "203.0.113.7", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	jobID := "job-1"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		currentJob := jobID
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"records": []any{map[string]any{"values": map[string]any{
				"host": "app.example.test", "ip": "203.0.113.7", "port": 443,
				"protocol": "https", "domain": "example.test", "title": "App",
			}}},
			"fields":   []string{"host", "ip", "port"},
			"query":    `domain="example.test"`,
			"metadata": map[string]any{"Job_ID": currentJob, "Request_Id": "req-1", "engine": "fofa"},
		})
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "secret-token", 5*time.Second)

	w := callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("search status=%d body=%s", w.Code, w.Body.String())
	}
	var first struct {
		QueryID           int64                        `json:"query_id"`
		ProviderJobID     string                       `json:"provider_job_id"`
		ProviderRequestID string                       `json:"provider_request_id"`
		Candidates        []db.TaskCyberspaceCandidate `json:"candidates"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if first.QueryID <= 0 || first.ProviderJobID != "job-1" || first.ProviderRequestID != "req-1" {
		t.Fatalf("first response source = %+v", first)
	}
	if len(first.Candidates) != 1 || first.Candidates[0].QueryID == nil ||
		*first.Candidates[0].QueryID != first.QueryID || first.Candidates[0].ProviderJobID != "job-1" {
		t.Fatalf("candidate source = %+v", first.Candidates)
	}
	var queryID int64
	var queryJob, queryReq string
	if err := pg.QueryRow(`SELECT id, provider_job_id, provider_request_id FROM task_cyberspace_queries
WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID).Scan(&queryID, &queryJob, &queryReq); err != nil {
		t.Fatal(err)
	}
	if queryID != first.QueryID || queryJob != "job-1" || queryReq != "req-1" {
		t.Fatalf("query audit source = %d/%s/%s", queryID, queryJob, queryReq)
	}

	candidateID := first.Candidates[0].ID
	w = callCyberspace(t, s.cyberspaceApproveCandidate, `{"reason":"人工确认","operator":"tester"}`,
		map[string]string{"id": task.ID, "candidate_id": fmt.Sprintf("%d", candidateID)})
	if w.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", w.Code, w.Body.String())
	}

	mu.Lock()
	jobID = "job-2"
	mu.Unlock()
	w = callCyberspace(t, s.cyberspaceSearch, `{"provider":"fofa","query":"domain=\"example.test\""}`,
		map[string]string{"id": task.ID})
	if w.Code != http.StatusOK {
		t.Fatalf("second search status=%d body=%s", w.Code, w.Body.String())
	}
	var second struct {
		QueryID           int64                        `json:"query_id"`
		ProviderJobID     string                       `json:"provider_job_id"`
		ProviderRequestID string                       `json:"provider_request_id"`
		Candidates        []db.TaskCyberspaceCandidate `json:"candidates"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	if second.QueryID == first.QueryID || second.ProviderJobID != "job-2" {
		t.Fatalf("second response source = %+v", second)
	}
	if len(second.Candidates) != 1 {
		t.Fatalf("second candidates = %+v", second.Candidates)
	}
	updated := second.Candidates[0]
	if updated.ID != candidateID || updated.Status != "approved" ||
		!strings.Contains(updated.Reason, "tester") || !strings.Contains(updated.Reason, "人工确认") {
		t.Fatalf("manual decision not preserved: %+v", updated)
	}
	if updated.QueryID == nil || *updated.QueryID != second.QueryID || updated.ProviderJobID != "job-2" {
		t.Fatalf("second candidate source = %+v", updated)
	}
}

func TestCyberMapSearchToolPersistsAndSummarizes(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cybermap tool", "example.test")
	taskID := cyberspaceTaskID(t, task)
	if _, err := pg.Assets().AddAgentScope(taskID, "ip", "203.0.113.7", "test", "manual"); err != nil {
		t.Fatal(err)
	}
	assetsBefore := countSQL(t, pg, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, taskID)
	scopeBefore := countSQL(t, pg, `SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID)
	intentsBefore := countSQL(t, pg, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID)

	records := make([]any, 12)
	for i := range records {
		records[i] = map[string]any{"values": map[string]any{
			"host": fmt.Sprintf("s%d.example.test", i), "ip": "203.0.113.7", "port": 443 + i,
			"protocol": "https", "domain": "example.test",
		}}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Errorf("authorization=%q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"records": records,
			"fields":  []string{"host", "ip", "port"},
			"query":   `domain="example.test"`,
			"metadata": map[string]any{
				"job_id": "job-tool", "request_id": "req-tool",
			},
		})
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "secret-token", 5*time.Second)

	tool := s.toolCyberMapSearch()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	res, err := tool.Call(ctx, json.RawMessage(`{"provider":"fofa","query":"domain=\"example.test\"","page":1,"page_size":20}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("tool call err=%v result=%s", err, res.Flatten())
	}
	text := res.Flatten()
	if strings.Contains(text, "secret-token") {
		t.Fatalf("tool result leaked token: %s", text)
	}
	var out struct {
		Provider          string           `json:"provider"`
		Query             string           `json:"query"`
		QueryID           int64            `json:"query_id"`
		ProviderJobID     string           `json:"provider_job_id"`
		ProviderRequestID string           `json:"provider_request_id"`
		Fetched           int              `json:"fetched"`
		Saved             int              `json:"saved"`
		AutoAccepted      int              `json:"auto_accepted"`
		Pending           int              `json:"pending"`
		Candidates        []map[string]any `json:"candidates"`
		Usage             map[string]any   `json:"usage"`
		Note              string           `json:"note"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("tool result is not JSON: %v\n%s", err, text)
	}
	if out.Provider != "fofa" || out.Query != `domain="example.test"` || out.QueryID <= 0 ||
		out.ProviderJobID != "job-tool" || out.ProviderRequestID != "req-tool" {
		t.Fatalf("tool result source = %+v", out)
	}
	if out.Fetched != 12 || out.Saved != 12 || out.AutoAccepted != 12 || out.Pending != 0 {
		t.Fatalf("tool result counts = %+v", out)
	}
	if len(out.Candidates) != 10 {
		t.Fatalf("candidate summary len=%d want 10", len(out.Candidates))
	}
	if out.Usage == nil || out.Usage["queries"] == nil {
		t.Fatalf("usage missing: %+v", out.Usage)
	}
	if !strings.Contains(out.Note, "不会自动加入任务范围") || !strings.Contains(out.Note, "授权") {
		t.Fatalf("note missing authorization boundary: %q", out.Note)
	}
	var linked, total int
	if err := pg.QueryRow(`SELECT count(*) FILTER (WHERE query_id=$2 AND provider_job_id=$3), count(*)
FROM task_cyberspace_candidates WHERE task_id=$1`, taskID, out.QueryID, "job-tool").Scan(&linked, &total); err != nil {
		t.Fatal(err)
	}
	if total != 12 || linked != 12 {
		t.Fatalf("linked candidates=%d total=%d", linked, total)
	}
	var auditStatus, auditJob string
	if err := pg.QueryRow(`SELECT status, provider_job_id FROM task_cyberspace_queries
WHERE id=$1 AND task_id=$2`, out.QueryID, taskID).Scan(&auditStatus, &auditJob); err != nil {
		t.Fatal(err)
	}
	if auditStatus != "success" || auditJob != "job-tool" {
		t.Fatalf("query audit = %s/%s", auditStatus, auditJob)
	}
	if assetsBefore != countSQL(t, pg, `SELECT count(*) FROM assets WHERE $1=ANY(task_ids)`, taskID) ||
		scopeBefore != countSQL(t, pg, `SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID) ||
		intentsBefore != countSQL(t, pg, `SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID) {
		t.Fatal("cybermap_search changed assets, scope or intents")
	}
}

func TestCyberMapSearchToolErrors(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	task := newCyberspaceTask(t, s.m, pg, "cybermap tool errors", "example.test")
	taskID := cyberspaceTaskID(t, task)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	tool := s.toolCyberMapSearch()
	call := func(input string) (string, bool) {
		t.Helper()
		res, err := tool.Call(ctx, json.RawMessage(input), nil)
		if err != nil {
			t.Fatalf("tool call returned error: %v", err)
		}
		return res.Flatten(), res.IsError
	}

	if text, isErr := func() (string, bool) {
		res, err := tool.Call(context.Background(), json.RawMessage(`{"provider":"fofa"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}(); !isErr || !strings.Contains(text, "缺少当前任务上下文") {
		t.Fatalf("missing task context result = %q error=%v", text, isErr)
	}
	if text, isErr := call(`{"provider":""}`); !isErr || !strings.Contains(text, "provider") {
		t.Fatalf("empty provider result = %q error=%v", text, isErr)
	}
	if text, isErr := call(`{"provider":"unknown"}`); !isErr || !strings.Contains(text, "provider 必须是") {
		t.Fatalf("invalid provider result = %q error=%v", text, isErr)
	}

	configureCyberMap(s, "", "", 0)
	if text, isErr := call(`{"provider":"fofa","query":"domain=\"example.test\""}`); !isErr ||
		!strings.Contains(text, "CyberMap 未配置") || !strings.Contains(text, "cybermap.base_url") {
		t.Fatalf("unconfigured result = %q error=%v", text, isErr)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"code":"quota_exhausted","message":"no credits secret-token"}}`))
	}))
	defer server.Close()
	configureCyberMap(s, server.URL, "secret-token", 5*time.Second)
	text, isErr := call(`{"provider":"fofa","query":"domain=\"example.test\""}`)
	if !isErr || !strings.Contains(text, "额度已耗尽") {
		t.Fatalf("quota result = %q error=%v", text, isErr)
	}
	if strings.Contains(text, "secret-token") {
		t.Fatalf("quota error leaked token: %s", text)
	}
	if countSQL(t, pg, `SELECT count(*) FROM task_cyberspace_candidates WHERE task_id=$1`, taskID) != 0 {
		t.Fatal("failed tool call persisted candidates")
	}
	var auditStatus string
	if err := pg.QueryRow(`SELECT status FROM task_cyberspace_queries WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID).Scan(&auditStatus); err != nil {
		t.Fatal(err)
	}
	if auditStatus != "quota_exhausted" {
		t.Fatalf("audit status = %q", auditStatus)
	}
}

func TestSeedCyberMapToolsDefaultsAndPreservesCustomBindings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	if _, err := m.pg.Exec(`DELETE FROM tools WHERE key=$1`, "cybermap_search"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("cybermap_tools_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedCyberMapTools()
	tool, err := m.pg.GetTool("cybermap_search")
	if err != nil || tool == nil {
		t.Fatalf("tool after seed = %+v err=%v", tool, err)
	}
	if len(tool.Agents) != 2 {
		t.Fatalf("default agents = %v, want planner/mainagent only", tool.Agents)
	}
	hasAgent := func(list []string, want string) bool {
		for _, item := range list {
			if item == want {
				return true
			}
		}
		return false
	}
	if !hasAgent(tool.Agents, "planner") || !hasAgent(tool.Agents, "mainagent") {
		t.Fatalf("default agents = %v", tool.Agents)
	}

	const custom = "custom-cybermap-agent"
	if err := m.pg.AddAgentToToolBinding(custom, []string{"cybermap_search"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.RemoveAgentFromTool(custom, "cybermap_search") })
	if err := m.pg.SetSetting("cybermap_tools_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedCyberMapTools()
	tool, err = m.pg.GetTool("cybermap_search")
	if err != nil || tool == nil {
		t.Fatalf("tool after second seed = %+v err=%v", tool, err)
	}
	if len(tool.Agents) != 3 || !hasAgent(tool.Agents, custom) ||
		!hasAgent(tool.Agents, "planner") || !hasAgent(tool.Agents, "mainagent") {
		t.Fatalf("custom binding not preserved cleanly: %v", tool.Agents)
	}
	if value, _, _ := m.pg.GetSetting("cybermap_tools_v1"); value != "true" {
		t.Fatalf("cybermap seed flag = %q", value)
	}
	runtimeFound := false
	tools, _ := s.hostTools()
	for _, item := range tools {
		if item.Name() == "cybermap_search" {
			runtimeFound = true
			break
		}
	}
	if !runtimeFound {
		t.Fatal("cybermap_search missing from runtime host tools")
	}

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tools/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tool health status=%d body=%s", rec.Code, rec.Body.String())
	}
	var health struct {
		MissingRuntime  []string `json:"missing_runtime"`
		UnseededRuntime []string `json:"unseeded_runtime"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	for _, key := range append(append([]string{}, health.MissingRuntime...), health.UnseededRuntime...) {
		if key == "cybermap_search" {
			t.Fatalf("cybermap_search health drift: %+v", health)
		}
	}
}
