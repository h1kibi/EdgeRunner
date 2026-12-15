package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCyberMapAgentToolsStandaloneAndExport(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	var (
		mu             sync.Mutex
		exportBody     map[string]any
		agentRunBody   map[string]any
		jobStatus      = "pending"
		searchCalls    int
		catalogCalls   int
		artifactCalled bool
	)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Errorf("authorization=%q", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/search":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["query"] != `domain="example.test"` || body["size"] != float64(2) {
				t.Errorf("search body=%v", body)
			}
			if body["cursor"] != nil {
				t.Errorf("first search unexpectedly carried cursor: %v", body["cursor"])
			}
			mu.Lock()
			searchCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"records": []any{
					map[string]any{"values": map[string]any{"host": "https://a.example.test", "ip": "203.0.113.10", "port": 443, "title": "A"}},
					map[string]any{"values": map[string]any{"host": "https://b.example.test", "ip": "203.0.113.11", "port": 8443, "title": "B"}},
				},
				"fields":      []string{"host", "ip", "port", "title"},
				"total":       12,
				"next_cursor": "cursor-2",
				"page":        1,
				"consumed":    1,
				"query":       body["query"],
				"metadata":    map[string]any{"job_id": "query-job-1"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/search/next":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["cursor"] != "cursor-2" || body["continuous"] != true {
				t.Errorf("next body=%v", body)
			}
			mu.Lock()
			searchCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"records":  []any{},
				"fields":   []string{"host", "ip"},
				"query":    body["query"],
				"metadata": map[string]any{},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/hosts/"):
			if !strings.HasSuffix(r.URL.Path, "/8.8.8.8") || r.URL.Query().Get("detail") != "false" {
				t.Errorf("host profile path=%q query=%q", r.URL.Path, r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"host": "8.8.8.8", "ports": []int{53, 443}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/stats":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["query"] != `app="nginx"` {
				t.Errorf("stats body=%v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"country": "CN", "count": 5}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/shodan/stats":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["query"] != "product:nginx" {
				t.Errorf("shodan stats body=%v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"facets": []any{map[string]any{"country": "CN"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/account":
			_ = json.NewEncoder(w).Encode(map[string]any{"account": "fofa-test"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/fields":
			mu.Lock()
			catalogCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"fields": []string{"host", "ip", "port"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/rules":
			if r.URL.Query().Get("keyword") != "致远" {
				t.Errorf("rules keyword=%q", r.URL.Query().Get("keyword"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": []any{map[string]any{"name": "致远OA", "query": `app="Seeyon"`}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/exports":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			exportBody = body
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "job-export-1",
				"kind":    "export",
				"status":  "pending",
				"payload": body,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/jobs/job-export-1":
			mu.Lock()
			status := jobStatus
			mu.Unlock()
			payload := map[string]any{"id": "job-export-1", "kind": "export", "status": status}
			if status == "completed" {
				payload["result"] = map[string]any{"records": 2}
				payload["payload"] = map[string]any{"filename": "renamed-assets.csv"}
			}
			_ = json.NewEncoder(w).Encode(payload)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/artifacts/job-export-1":
			mu.Lock()
			artifactCalled = true
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Disposition", `inline; filename="evil.html"`)
			_, _ = io.WriteString(w, "host,ip,port\na.example.test,203.0.113.10,443\n")
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agent/runs":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			agentRunBody = body
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"job_id": "agent-job-1",
				"run":    map[string]any{"state": "completed", "result_count": 1, "assets": []any{map[string]any{"host": "a.example.test"}}},
			})
		default:
			t.Errorf("unexpected CyberMap request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fake.Close()
	configureCyberMap(s, fake.URL, "secret-token", 5*time.Second)

	ctx := context.Background()
	queryTool := s.toolCyberMapQuery()
	res, err := queryTool.Call(ctx, json.RawMessage(`{"engine":"fofa","query":"domain=\"example.test\"","size":2}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("query tool err=%v result=%s", err, res.Flatten())
	}
	var queryOut struct {
		Engine     string           `json:"engine"`
		Total      int              `json:"total"`
		NextCursor string           `json:"next_cursor"`
		Records    []map[string]any `json:"records"`
		Metadata   map[string]any   `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &queryOut); err != nil {
		t.Fatalf("decode query tool result: %v\n%s", err, res.Flatten())
	}
	if queryOut.Engine != "fofa" || queryOut.Total != 12 || queryOut.NextCursor != "cursor-2" ||
		len(queryOut.Records) != 2 || queryOut.Metadata["job_id"] != "query-job-1" {
		t.Fatalf("query result=%+v", queryOut)
	}
	if strings.Contains(res.Flatten(), "secret-token") {
		t.Fatalf("query result leaked service token: %s", res.Flatten())
	}

	res, err = queryTool.Call(ctx, json.RawMessage(`{"engine":"fofa","query":"domain=\"example.test\"","cursor":"cursor-2","size":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("next query tool err=%v result=%s", err, res.Flatten())
	}
	mu.Lock()
	if searchCalls != 2 {
		t.Fatalf("search calls=%d want 2", searchCalls)
	}
	mu.Unlock()

	res, err = s.toolCyberMapHostProfile().Call(ctx, json.RawMessage(`{"engine":"fofa","host":"8.8.8.8","detail":false}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"ports"`) {
		t.Fatalf("host profile err=%v result=%s", err, res.Flatten())
	}
	res, err = s.toolCyberMapStats().Call(ctx, json.RawMessage(`{"engine":"hunter","query":"app=\"nginx\"","fields":["country"],"size":5}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("hunter stats should be rejected locally: err=%v result=%s", err, res.Flatten())
	}
	res, err = s.toolCyberMapStats().Call(ctx, json.RawMessage(`{"engine":"shodan","query":"product:nginx","fields":["country"],"size":5}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "facets") {
		t.Fatalf("shodan stats err=%v result=%s", err, res.Flatten())
	}
	res, err = s.toolCyberMapStats().Call(ctx, json.RawMessage(`{"engine":"fofa","query":"app=\"nginx\"","fields":["country"],"size":5}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "country") {
		t.Fatalf("fofa stats err=%v result=%s", err, res.Flatten())
	}
	res, err = s.toolCyberMapAccount().Call(ctx, json.RawMessage(`{"engine":"fofa"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "fofa-test") {
		t.Fatalf("account err=%v result=%s", err, res.Flatten())
	}
	res, err = s.toolCyberMapCatalog().Call(ctx, json.RawMessage(`{"kind":"rules","keyword":"致远"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "致远OA") {
		t.Fatalf("catalog rules err=%v result=%s", err, res.Flatten())
	}
	res, err = s.toolCyberMapCatalog().Call(ctx, json.RawMessage(`{"kind":"fields"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"host"`) {
		t.Fatalf("catalog fields err=%v result=%s", err, res.Flatten())
	}
	mu.Lock()
	if catalogCalls == 0 {
		t.Fatal("fields catalog endpoint was not tested")
	}
	mu.Unlock()

	// Export tool: creates local index and exposes a download URL.
	res, err = s.toolCyberMapExport().Call(ctx, json.RawMessage(`{"engine":"fofa","query":"domain=\"example.test\"","format":"csv","filename":"assets.csv","max_records":50,"max_pages":2}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("export tool err=%v result=%s", err, res.Flatten())
	}
	var exportOut struct {
		JobID       string `json:"job_id"`
		Status      string `json:"status"`
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &exportOut); err != nil {
		t.Fatalf("decode export result: %v\n%s", err, res.Flatten())
	}
	if exportOut.JobID != "job-export-1" || exportOut.Status != "pending" ||
		exportOut.DownloadURL != "/api/cybermap/exports/job-export-1/artifact" {
		t.Fatalf("export result=%+v", exportOut)
	}
	mu.Lock()
	if exportBody == nil || exportBody["format"] != "csv" || exportBody["engine"] != "fofa" {
		t.Fatalf("export request body=%v", exportBody)
	}
	searchBody, _ := exportBody["search"].(map[string]any)
	if searchBody == nil || searchBody["max_records"] != float64(50) || searchBody["max_pages"] != float64(2) {
		t.Fatalf("export search body=%v", searchBody)
	}
	mu.Unlock()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM cybermap_exports WHERE job_id=$1`, "job-export-1") })

	// Status tool polls CyberMap and refreshes the local row.
	mu.Lock()
	jobStatus = "completed"
	mu.Unlock()
	res, err = s.toolCyberMapExportStatus().Call(ctx, json.RawMessage(`{"job_id":"job-export-1"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("export status err=%v result=%s", err, res.Flatten())
	}
	var statusOut struct {
		Status      string `json:"status"`
		Filename    string `json:"filename"`
		RecordCount int64  `json:"record_count"`
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &statusOut); err != nil {
		t.Fatalf("decode export status: %v\n%s", err, res.Flatten())
	}
	if statusOut.Status != "completed" || statusOut.Filename != "renamed-assets.csv" ||
		statusOut.RecordCount != 2 || statusOut.DownloadURL == "" {
		t.Fatalf("export status=%+v", statusOut)
	}
	persisted, err := pg.GetCyberMapExport("job-export-1")
	if err != nil || persisted == nil || persisted.Filename != "renamed-assets.csv" {
		t.Fatalf("refreshed filename not persisted: row=%+v err=%v", persisted, err)
	}

	// Artifact proxy streams the CyberMap file and enforces local job ownership.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetPathValue("job_id", "job-export-1")
	w := httptest.NewRecorder()
	s.cyberMapDownloadExport(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "a.example.test") {
		t.Fatalf("download status=%d body=%q", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("download content-type=%q", ct)
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download nosniff=%q", w.Header().Get("X-Content-Type-Options"))
	}
	if disposition := w.Header().Get("Content-Disposition"); !strings.HasPrefix(disposition, "attachment") ||
		!strings.Contains(disposition, "renamed-assets.csv") || strings.Contains(strings.ToLower(disposition), "inline") {
		t.Fatalf("download disposition=%q", disposition)
	}
	mu.Lock()
	if !artifactCalled {
		t.Fatal("artifact endpoint was not called")
	}
	mu.Unlock()

	// Agent-run tool invokes CyberMap's own AI planning endpoint without a task.
	res, err = s.toolCyberMapAgentRun().Call(ctx, json.RawMessage(`{"intent":"收集 example.com 对外资产","engine":"all","max_records":25,"max_pages":2}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("agent run err=%v result=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "agent-job-1") {
		t.Fatalf("agent run result=%s", res.Flatten())
	}
	mu.Lock()
	if agentRunBody == nil || agentRunBody["engine"] != "all" || agentRunBody["intent"] != "收集 example.com 对外资产" {
		t.Fatalf("agent run body=%v", agentRunBody)
	}
	mu.Unlock()
}

func TestCyberMapAgentConfigAPI(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	keys := []string{settingCyberMapBaseURL, settingCyberMapTokenCipher, settingCyberMapTimeoutSec}
	previous := map[string]string{}
	present := map[string]bool{}
	for _, key := range keys {
		if value, ok, err := pg.GetSetting(key); err == nil && ok {
			previous[key], present[key] = value, true
		}
	}
	t.Cleanup(func() {
		for _, key := range keys {
			if present[key] {
				_ = pg.SetSetting(key, previous[key])
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
		}
		s.reloadCyberMapSettings()
	})

	call := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/api/cybermap/config", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.putCyberMapConfig(w, r)
		return w
	}

	w := call(`{"base_url":" http://127.0.0.1:9000/ ","token":"ui-token-secret","timeout_seconds":45}`)
	if w.Code != http.StatusOK {
		t.Fatalf("save config status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "ui-token-secret") {
		t.Fatalf("config response leaked token: %s", w.Body.String())
	}
	var saved struct {
		Configured     bool   `json:"configured"`
		BaseURL        string `json:"base_url"`
		TokenSet       bool   `json:"token_set"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		Source         string `json:"source"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if !saved.Configured || !saved.TokenSet || saved.BaseURL != "http://127.0.0.1:9000" ||
		saved.TimeoutSeconds != 45 || saved.Source != "agent" {
		t.Fatalf("saved config response=%+v", saved)
	}
	cfg := s.cyberMapSettingsSnapshot()
	if cfg.BaseURL != "http://127.0.0.1:9000" || cfg.Token != "ui-token-secret" || cfg.Timeout != 45*time.Second {
		t.Fatalf("effective config=%+v", cfg)
	}
	cipher, ok, err := pg.GetSetting(settingCyberMapTokenCipher)
	if err != nil || !ok || cipher == "" || cipher == "ui-token-secret" || strings.Contains(cipher, "ui-token-secret") {
		t.Fatalf("token cipher storage invalid: ok=%v cipher=%q err=%v", ok, cipher, err)
	}

	// A blank token preserves the stored token while updating other fields.
	w = call(`{"base_url":"http://127.0.0.1:9001","token":"","timeout_seconds":30}`)
	if w.Code != http.StatusOK {
		t.Fatalf("update without token status=%d body=%s", w.Code, w.Body.String())
	}
	cfg = s.cyberMapSettingsSnapshot()
	if cfg.BaseURL != "http://127.0.0.1:9001" || cfg.Token != "ui-token-secret" || cfg.Timeout != 30*time.Second {
		t.Fatalf("effective config after blank token=%+v", cfg)
	}

	for _, body := range []string{
		`{"base_url":"ftp://127.0.0.1:9000"}`,
		`{"base_url":"http://user:pass@127.0.0.1:9000"}`,
		`{"base_url":"http://127.0.0.1:9000","timeout_seconds":0}`,
		`{"base_url":"http://127.0.0.1:9000","timeout_seconds":301}`,
	} {
		if w := call(body); w.Code != http.StatusBadRequest {
			t.Fatalf("invalid config body=%s status=%d body=%s", body, w.Code, w.Body.String())
		}
	}
}

func TestCyberMapAgentPromptAndBindings(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	agentRow, err := pg.GetAgentByKey(cyberMapAgentKey)
	if err != nil {
		t.Fatal(err)
	}
	if agentRow == nil || agentRow.Name != "CyberMap" || agentRow.Role != "assistant" || !agentRow.Builtin {
		t.Fatalf("cybermap builtin agent=%+v", agentRow)
	}
	seedPrompts(pg)
	prompt, err := pg.CurrentPrompt(agentRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prompt, "CyberMap") || !strings.Contains(prompt, "cybermap_export") {
		t.Fatalf("cybermap prompt not seeded: %q", prompt)
	}
	defs := map[string]bool{}
	tools := s.cyberMapAgentTools()
	seen := map[string]bool{}
	for _, tool := range tools {
		seen[tool.Name()] = true
		for _, agent := range cyberMapAgentToolDefaultAgents(tool.Name()) {
			if agent == cyberMapAgentKey {
				defs[tool.Name()] = true
			}
		}
	}
	for _, want := range []string{
		cyberMapQueryToolName, cyberMapHostProfileToolName, cyberMapStatsToolName,
		cyberMapAccountToolName, cyberMapCatalogToolName, cyberMapExportToolName,
		cyberMapExportStatusToolName, cyberMapAgentRunToolName,
	} {
		if !seen[want] || !defs[want] {
			t.Fatalf("cybermap tool %s missing or not bound to cybermap", want)
		}
	}
	if got := cyberMapAgentToolDefaultAgents(cyberMapAgentRunToolName); len(got) != 3 || got[1] != "planner" || got[2] != "mainagent" {
		t.Fatalf("agent_run default bindings=%v", got)
	}
}

func TestCyberMapExportDownloadSafetyAndFailureStates(t *testing.T) {
	s, pg := newCyberspaceTestServer(t)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/jobs/job-failed":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":     "job-failed",
				"kind":   "export",
				"status": "failed",
				"error":  map[string]any{"code": "quota_exhausted", "message": "导出额度已用完"},
			})
		case "/v1/jobs/job-refresh-error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"upstream down"}`)
		case "/v1/artifacts/job-headers":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Disposition", `inline; filename="evil.html"`)
			_, _ = io.WriteString(w, "<script>alert(1)</script>")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fake.Close()
	configureCyberMap(s, fake.URL, "secret-token", 5*time.Second)

	rows := []struct {
		jobID, filename, status string
	}{
		{"job-failed", "assets.csv", "pending"},
		{"job-refresh-error", "assets.csv", "pending"},
		{"job-headers", "evil\r\nX-Injected: 1.html", "completed"},
	}
	for _, row := range rows {
		if _, err := pg.CreateCyberMapExport(row.jobID, "fofa", "csv", `domain="example.test"`, row.filename, row.status); err != nil {
			t.Fatal(err)
		}
		jobID := row.jobID
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM cybermap_exports WHERE job_id=$1`, jobID) })
	}

	ctx := context.Background()
	statusTool := s.toolCyberMapExportStatus()

	res, err := statusTool.Call(ctx, json.RawMessage(`{"job_id":"job-failed"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("failed status err=%v result=%s", err, res.Flatten())
	}
	var failedOut struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &failedOut); err != nil {
		t.Fatalf("decode failed status: %v\n%s", err, res.Flatten())
	}
	if failedOut.Status != "failed" || !strings.Contains(failedOut.Error, "quota_exhausted") {
		t.Fatalf("failed status=%+v", failedOut)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetPathValue("job_id", "job-failed")
	s.cyberMapDownloadExport(w, req)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "quota_exhausted") ||
		strings.Contains(w.Body.String(), "尚未完成") {
		t.Fatalf("failed download status=%d body=%s", w.Code, w.Body.String())
	}

	res, err = statusTool.Call(ctx, json.RawMessage(`{"job_id":"job-refresh-error"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("refresh error status err=%v result=%s", err, res.Flatten())
	}
	var refreshOut struct {
		Status       string `json:"status"`
		RefreshError string `json:"refresh_error"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &refreshOut); err != nil {
		t.Fatalf("decode refresh error status: %v\n%s", err, res.Flatten())
	}
	if refreshOut.Status != "pending" || refreshOut.RefreshError == "" {
		t.Fatalf("refresh error status=%+v", refreshOut)
	}
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetPathValue("job_id", "job-refresh-error")
	s.cyberMapDownloadExport(w, req)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "刷新导出任务状态失败") ||
		strings.Contains(w.Body.String(), "尚未完成") {
		t.Fatalf("refresh error download status=%d body=%s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetPathValue("job_id", "job-headers")
	s.cyberMapDownloadExport(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("unsafe header download status=%d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("content-type=%q", ct)
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("nosniff=%q", w.Header().Get("X-Content-Type-Options"))
	}
	disposition := w.Header().Get("Content-Disposition")
	if !strings.HasPrefix(disposition, "attachment") || strings.Contains(strings.ToLower(disposition), "inline") ||
		strings.ContainsAny(disposition, "\r\n") || strings.Contains(disposition, "X-Injected") {
		t.Fatalf("disposition=%q", disposition)
	}
	if !strings.Contains(disposition, "job-headers.csv") {
		t.Fatalf("disposition fallback filename missing: %q", disposition)
	}
}
