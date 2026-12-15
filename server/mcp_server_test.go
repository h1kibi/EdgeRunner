package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

func newMCPTestSetup(t *testing.T) (*Server, *Manager, http.Handler) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{
		m: m, engine: NewEngine(m), ctx: ctx,
		jwtKey:         []byte(strings.Repeat("k", 32)),
		chatBusy:       map[string]bool{},
		chatCancel:     map[string]context.CancelCauseFunc{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
		taskAgents:     map[string]*taskAgentBundle{},
	}
	t.Cleanup(func() {
		cancel()
		stopAllServerTasks(s, m)
		_ = m.Close()
	})
	return s, m, s.Handler()
}

func createTestMCPToken(t *testing.T, m *Manager, name string, scopes []string, taskIDs []int64, cidrs []string) (string, *db.MCPToken) {
	t.Helper()
	plain, tok, err := m.pg.CreateMCPToken(name+"-"+strconv.FormatInt(time.Now().UnixNano(), 10),
		scopes, taskIDs, cidrs, nil, "test")
	if err != nil {
		t.Fatalf("create mcp token: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM mcp_call_audit WHERE token_id=$1`, tok.ID)
		_, _ = m.pg.Exec(`DELETE FROM mcp_tokens WHERE id=$1`, tok.ID)
	})
	return plain, tok
}

func createTestTask(t *testing.T, m *Manager, description, goal string) (*Task, int64) {
	t.Helper()
	task, err := m.CreateTask(description, goal, nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	return task, id
}

func postMCP(t *testing.T, h http.Handler, token, remote, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type mcpTestRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type mcpTestToolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func decodeMCPResponse(t *testing.T, rec *httptest.ResponseRecorder) mcpTestRPCResponse {
	t.Helper()
	var resp mcpTestRPCResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode MCP response: %v body=%s", err, rec.Body.String())
	}
	return resp
}

func callMCPTool(t *testing.T, h http.Handler, token, remote, tool string, args any) (mcpTestRPCResponse, mcpTestToolResult) {
	t.Helper()
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": tool, "arguments": args},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := postMCP(t, h, token, remote, string(raw))
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call %s status=%d body=%s", tool, rec.Code, rec.Body.String())
	}
	resp := decodeMCPResponse(t, rec)
	var result mcpTestToolResult
	if len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatalf("decode tool result: %v body=%s", err, rec.Body.String())
		}
	}
	return resp, result
}

func mcpToolText(result mcpTestToolResult) string {
	var b strings.Builder
	for _, c := range result.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

func adminRequest(t *testing.T, h http.Handler, jwtToken, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if jwtToken != "" {
		req.Header.Set("Authorization", "Bearer "+jwtToken)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMCPTokenAdminAPI(t *testing.T) {
	s, m, h := newMCPTestSetup(t)
	jwtToken, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	if rec := adminRequest(t, h, "", http.MethodPost, "/api/mcp-tokens", map[string]any{"name": "no-auth"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without JWT status=%d body=%s", rec.Code, rec.Body.String())
	}

	createBody := map[string]any{
		"name":             "admin-token",
		"scopes":           []string{"read", "task_control"},
		"allowed_task_ids": []int64{7},
		"allowed_cidrs":    []string{"10.0.0.0/8", "2001:db8::/32"},
		"expires_at":       "2030-01-01T00:00:00Z",
	}
	rec := adminRequest(t, h, jwtToken, http.MethodPost, "/api/mcp-tokens", createBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	plaintext, _ := created["token"].(string)
	if !strings.HasPrefix(plaintext, "artex_mcp_") {
		t.Fatalf("create response token=%q body=%s", plaintext, rec.Body.String())
	}
	if _, exists := created["token_hash"]; exists {
		t.Fatal("create response exposed token_hash")
	}
	idFloat, _ := created["id"].(float64)
	tokenID := int64(idFloat)
	if tokenID <= 0 {
		t.Fatalf("create response id missing: %v", created)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM mcp_tokens WHERE id=$1`, tokenID) })
	if created["name"] != "admin-token" || created["expires_at"] == nil || created["revoked_at"] != nil {
		t.Fatalf("create metadata = %v", created)
	}

	var storedHash string
	if err := m.pg.QueryRow(`SELECT token_hash FROM mcp_tokens WHERE id=$1`, tokenID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != fmt.Sprintf("%x", sha256.Sum256([]byte(plaintext))) || storedHash == plaintext {
		t.Fatalf("stored token_hash = %q", storedHash)
	}
	var rowJSON string
	if err := m.pg.QueryRow(`SELECT row_to_json(t)::text FROM mcp_tokens t WHERE id=$1`, tokenID).Scan(&rowJSON); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rowJSON, plaintext) {
		t.Fatal("token plaintext persisted in database")
	}

	rec = adminRequest(t, h, jwtToken, http.MethodGet, "/api/mcp-tokens", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list tokens status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), plaintext) || strings.Contains(rec.Body.String(), storedHash) ||
		strings.Contains(rec.Body.String(), "token_hash") {
		t.Fatalf("list response leaked secret: %s", rec.Body.String())
	}
	var listed struct {
		Tokens []map[string]any `json:"tokens"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tok := range listed.Tokens {
		if int64(tok["id"].(float64)) != tokenID {
			continue
		}
		found = true
		if tok["name"] != "admin-token" {
			t.Fatalf("listed token = %v", tok)
		}
	}
	if !found {
		t.Fatal("created token not in list")
	}

	for name, body := range map[string]map[string]any{
		"unknown scope":  {"name": "bad", "scopes": []string{"admin"}},
		"invalid cidr":   {"name": "bad", "allowed_cidrs": []string{"not-a-cidr"}},
		"invalid expiry": {"name": "bad", "expires_at": "not-rfc3339"},
		"control name":   {"name": "bad\u0001name"},
	} {
		rec := adminRequest(t, h, jwtToken, http.MethodPost, "/api/mcp-tokens", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d body=%s", name, rec.Code, rec.Body.String())
		}
	}

	rec = adminRequest(t, h, jwtToken, http.MethodPost, "/api/mcp-tokens/"+strconv.FormatInt(tokenID, 10)+"/revoke", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	var revoked map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &revoked); err != nil {
		t.Fatal(err)
	}
	revokedAt, _ := revoked["revoked_at"].(string)
	if revokedAt == "" {
		t.Fatalf("revoke response = %v", revoked)
	}
	time.Sleep(5 * time.Millisecond)
	rec = adminRequest(t, h, jwtToken, http.MethodPost, "/api/mcp-tokens/"+strconv.FormatInt(tokenID, 10)+"/revoke", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("repeat revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	var revokedAgain map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &revokedAgain)
	if revokedAgain["revoked_at"] != revokedAt {
		t.Fatalf("idempotent revoke changed revoked_at: %v -> %v", revokedAt, revokedAgain["revoked_at"])
	}
	rec = adminRequest(t, h, jwtToken, http.MethodDelete, "/api/mcp-tokens/"+strconv.FormatInt(tokenID, 10), nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), revokedAt) {
		t.Fatalf("delete revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMCPEndpointAuthAndProtocol(t *testing.T) {
	_, m, h := newMCPTestSetup(t)
	readToken, _ := createTestMCPToken(t, m, "endpoint", []string{db.MCPScopeRead}, nil, nil)
	expiredAt := time.Now().Add(-time.Hour)
	expiredPlain, expiredTok, err := m.pg.CreateMCPToken("endpoint-expired", []string{db.MCPScopeRead}, nil, nil, &expiredAt, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM mcp_tokens WHERE id=$1`, expiredTok.ID)
	})
	revokedPlain, revokedTok := createTestMCPToken(t, m, "endpoint-revoked", []string{db.MCPScopeRead}, nil, nil)
	if _, err := m.pg.RevokeMCPToken(revokedTok.ID); err != nil {
		t.Fatal(err)
	}
	cidrToken, _ := createTestMCPToken(t, m, "endpoint-cidr", []string{db.MCPScopeRead}, nil, []string{"10.0.0.0/8"})
	ipv6Token, _ := createTestMCPToken(t, m, "endpoint-ipv6", []string{db.MCPScopeRead}, nil, []string{"2001:db8::/32"})

	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	if rec := postMCP(t, h, "", "192.0.2.1:1234", initialize); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postMCP(t, h, "artex_mcp_wrong-token", "192.0.2.1:1234", initialize); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postMCP(t, h, expiredPlain, "192.0.2.1:1234", initialize); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postMCP(t, h, revokedPlain, "192.0.2.1:1234", initialize); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postMCP(t, h, cidrToken, "203.0.113.10:5555", initialize); rec.Code != http.StatusForbidden {
		t.Fatalf("source CIDR denial status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postMCP(t, h, cidrToken, "10.1.2.3:5555", initialize); rec.Code != http.StatusOK {
		t.Fatalf("allowed source status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := postMCP(t, h, ipv6Token, "[2001:db8::5]:1234", initialize); rec.Code != http.StatusOK {
		t.Fatalf("allowed IPv6 source status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec := postMCP(t, h, readToken, "192.0.2.1:1234", initialize)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeMCPResponse(t, rec)
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools map[string]any `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(resp.Result, &initResult); err != nil {
		t.Fatalf("decode initialize result: %v body=%s", err, rec.Body.String())
	}
	if initResult.ProtocolVersion != "2025-06-18" || initResult.Capabilities.Tools == nil ||
		initResult.ServerInfo.Name != "EdgeRunner" || initResult.ServerInfo.Version == "" {
		t.Fatalf("initialize result = %+v", initResult)
	}

	notify := `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`
	rec = postMCP(t, h, readToken, "192.0.2.1:1234", notify)
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Fatalf("notification status=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec := postMCP(t, h, readToken, "192.0.2.1:1234", `{not-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = postMCP(t, h, readToken, "192.0.2.1:1234", `{"jsonrpc":"2.0","id":"abc","method":"no/such"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("unknown method status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp = decodeMCPResponse(t, rec)
	if resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("unknown method response = %+v body=%s", resp, rec.Body.String())
	}
	if rec := postMCP(t, h, readToken, "192.0.2.1:1234", strings.Repeat("a", maxMCPRequestBody+64)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d body=%s", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, req)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp status=%d body=%s", getRec.Code, getRec.Body.String())
	}
}

func TestMCPToolsListReadIsolationAndAudit(t *testing.T) {
	_, m, h := newMCPTestSetup(t)
	task1, task1ID := createTestTask(t, m, "alpha task", "goal alpha")
	_, task2ID := createTestTask(t, m, "beta task", "goal beta")

	finding1, err := m.pg.AddFinding(task1ID, 0, "SQLi", "SQL 注入", "high", "summary one", "poc one", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.pg.AddFinding(task2ID, 0, "XSS", "反射 XSS", "low", "summary two", "poc two", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	readOnly, readOnlyTok := createTestMCPToken(t, m, "read-only", []string{db.MCPScopeRead}, nil, nil)
	listRec := postMCP(t, h, readOnly, "192.0.2.1:1234", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if listRec.Code != http.StatusOK {
		t.Fatalf("tools/list status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	listResp := decodeMCPResponse(t, listRec)
	var toolsResult struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(listResp.Result, &toolsResult); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range toolsResult.Tools {
		if tool.Name == "" || tool.Description == "" || tool.InputSchema == nil {
			t.Fatalf("incomplete tool definition: %+v", tool)
		}
		names[tool.Name] = true
	}
	if !names["list_tasks"] || !names["get_task"] || !names["list_findings"] || names["create_task"] || names["pause_task"] || names["add_task_hint"] {
		t.Fatalf("read-only tools = %v", names)
	}

	resp, result := callMCPTool(t, h, readOnly, "192.0.2.1:1234", "pause_task", map[string]any{"task_id": task1ID})
	if resp.Error == nil || resp.Error.Code != -32003 || result.IsError {
		t.Fatalf("scope denied response=%+v result=%+v", resp, result)
	}
	resp, _ = callMCPTool(t, h, readOnly, "192.0.2.1:1234", "unknown_tool", map[string]any{})
	if resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("unknown tool response=%+v", resp)
	}

	restricted, restrictedTok := createTestMCPToken(t, m, "task-restricted", []string{db.MCPScopeRead}, []int64{task1ID}, nil)
	_, result = callMCPTool(t, h, restricted, "192.0.2.1:1234", "list_tasks", map[string]any{})
	if result.IsError {
		t.Fatalf("restricted list_tasks isError: %s", mcpToolText(result))
	}
	var tasks []map[string]any
	if err := json.Unmarshal([]byte(mcpToolText(result)), &tasks); err != nil {
		t.Fatalf("decode list_tasks: %v text=%s", err, mcpToolText(result))
	}
	if len(tasks) != 1 || tasks[0]["id"] != task1.ID {
		t.Fatalf("restricted list_tasks = %+v", tasks)
	}
	if _, hasUpdated := tasks[0]["updated_at"]; !hasUpdated {
		t.Fatalf("list_tasks missing updated_at: %+v", tasks[0])
	}

	resp, _ = callMCPTool(t, h, restricted, "192.0.2.1:1234", "get_task", map[string]any{"task_id": task2ID})
	if resp.Error == nil || resp.Error.Code != -32003 {
		t.Fatalf("cross-task get_task response=%+v", resp)
	}
	resp, result = callMCPTool(t, h, restricted, "192.0.2.1:1234", "list_findings", map[string]any{"task_id": task2ID})
	if resp.Error == nil || resp.Error.Code != -32003 {
		t.Fatalf("cross-task list_findings response=%+v", resp)
	}
	_, result = callMCPTool(t, h, restricted, "192.0.2.1:1234", "get_task", map[string]any{
		"task_id":  task1ID,
		"password": "supersecret",
		"nested":   map[string]any{"cookie": "cookie-secret"},
	})
	if result.IsError {
		t.Fatalf("get_task isError: %s", mcpToolText(result))
	}
	var taskDetail map[string]any
	if err := json.Unmarshal([]byte(mcpToolText(result)), &taskDetail); err != nil {
		t.Fatal(err)
	}
	if taskDetail["id"] != task1.ID || taskDetail["status"] == "" || taskDetail["findings"] == nil {
		t.Fatalf("get_task detail = %+v", taskDetail)
	}

	_, result = callMCPTool(t, h, restricted, "192.0.2.1:1234", "list_findings", map[string]any{
		"task_id": task1ID, "severity": "high", "status": "pending",
	})
	if result.IsError {
		t.Fatalf("list_findings isError: %s", mcpToolText(result))
	}
	var findings []map[string]any
	if err := json.Unmarshal([]byte(mcpToolText(result)), &findings); err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0]["id"].(float64) != float64(finding1) ||
		findings[0]["name"] != "SQL 注入" || findings[0]["vulnclass"] != "SQLi" ||
		findings[0]["severity"] != "high" || findings[0]["summary"] != "summary one" {
		t.Fatalf("list_findings result = %+v", findings)
	}
	if _, leaked := findings[0]["evidence"]; leaked {
		t.Fatal("list_findings leaked evidence")
	}

	// 无任务限制的只读令牌能看到 task2 的发现，证明 task 隔离过滤生效。
	_, result = callMCPTool(t, h, readOnly, "192.0.2.1:1234", "list_tasks", map[string]any{"status": "created", "limit": 100})
	if result.IsError {
		t.Fatalf("list_tasks status filter isError: %s", mcpToolText(result))
	}
	_, result = callMCPTool(t, h, readOnly, "192.0.2.1:1234", "list_findings", map[string]any{"task_id": task2ID})
	if result.IsError {
		t.Fatalf("task2 findings isError: %s", mcpToolText(result))
	}
	var task2Findings []map[string]any
	if err := json.Unmarshal([]byte(mcpToolText(result)), &task2Findings); err != nil {
		t.Fatal(err)
	}
	if len(task2Findings) != 1 || task2Findings[0]["vulnclass"] != "XSS" {
		t.Fatalf("task2 findings = %+v", task2Findings)
	}

	_, result = callMCPTool(t, h, readOnly, "192.0.2.1:1234", "list_tasks", map[string]any{"status": "bogus"})
	if !result.IsError {
		t.Fatal("invalid status should return isError")
	}
	_, result = callMCPTool(t, h, readOnly, "192.0.2.1:1234", "get_task", map[string]any{})
	if !result.IsError || !strings.Contains(mcpToolText(result), "task_id") {
		t.Fatalf("missing task_id result = %+v", result)
	}
	_, result = callMCPTool(t, h, readOnly, "192.0.2.1:1234", "list_findings", map[string]any{"task_id": task1ID, "severity": "bogus"})
	if !result.IsError || !strings.Contains(mcpToolText(result), "severity") {
		t.Fatalf("invalid severity result = %+v", result)
	}

	audits, err := m.pg.ListMCPAudits(200)
	if err != nil {
		t.Fatal(err)
	}
	var deniedSeen, okSeen, unknownSeen, redactedAuditID int64
	for _, audit := range audits {
		if audit.TokenID == restrictedTok.ID {
			switch {
			case audit.Tool == "get_task" && audit.TaskID == task2ID && !audit.Allowed && audit.Status == "denied":
				deniedSeen = audit.ID
			case audit.Tool == "get_task" && audit.TaskID == task1ID && audit.Allowed && audit.Status == "ok":
				okSeen = audit.ID
				if audit.Arguments["password"] == "***" {
					redactedAuditID = audit.ID
				}
			}
		}
		if audit.TokenID == readOnlyTok.ID && audit.Tool == "unknown_tool" && audit.Status == "unknown_tool" {
			unknownSeen = audit.ID
		}
	}
	if deniedSeen == 0 || okSeen == 0 || unknownSeen == 0 || redactedAuditID == 0 {
		t.Fatalf("audit rows missing: denied=%d ok=%d unknown=%d redacted=%d", deniedSeen, okSeen, unknownSeen, redactedAuditID)
	}
	var rawArgs string
	if err := m.pg.QueryRow(`SELECT arguments::text FROM mcp_call_audit WHERE id=$1`, redactedAuditID).Scan(&rawArgs); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawArgs, "supersecret") || strings.Contains(rawArgs, "cookie-secret") || !strings.Contains(rawArgs, "***") {
		t.Fatalf("audit arguments not redacted: %s", rawArgs)
	}
}

func TestMCPCreateControlHintAndRateLimit(t *testing.T) {
	_, m, h := newMCPTestSetup(t)
	task1, task1ID := createTestTask(t, m, "control task", "goal")
	_, task2ID := createTestTask(t, m, "other task", "goal")
	fullToken, fullTok := createTestMCPToken(t, m, "full", []string{
		db.MCPScopeRead, db.MCPScopeTaskCreate, db.MCPScopeTaskControl,
	}, nil, nil)

	// create_task 成功：复用任务创建路径。
	_, result := callMCPTool(t, h, fullToken, "192.0.2.1:1234", "create_task", map[string]any{
		"name":            "from mcp",
		"description":     "mcp created task",
		"goal":            "verify create",
		"engagement_type": "benchmark",
	})
	if result.IsError {
		t.Fatalf("create_task isError: %s", mcpToolText(result))
	}
	var created struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(mcpToolText(result)), &created); err != nil {
		t.Fatalf("decode create_task result: %v text=%s", err, mcpToolText(result))
	}
	createdID, _ := strconv.ParseInt(created.ID, 10, 64)
	if createdID <= 0 || created.Status == "" {
		t.Fatalf("create_task result = %+v", created)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(createdID) })
	if _, ok := m.Task(created.ID); !ok {
		t.Fatal("created task not registered in manager")
	}

	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"missing engagement", map[string]any{"description": "x", "goal": "y"}, "engagement_type"},
		{"bad cidr", map[string]any{"description": "x", "goal": "y", "engagement_type": "src", "authorized_cidrs": []string{"bad-cidr"}}, "CIDR"},
		{"unknown field", map[string]any{"description": "x", "goal": "y", "engagement_type": "benchmark", "llm_profile_ids": []int{1}}, "参数"},
		{"empty description", map[string]any{"description": " ", "goal": "y", "engagement_type": "benchmark"}, "description"},
	} {
		_, res := callMCPTool(t, h, fullToken, "192.0.2.1:1234", "create_task", tc.args)
		if !res.IsError || !strings.Contains(mcpToolText(res), tc.want) {
			t.Fatalf("%s: result=%+v text=%s", tc.name, res, mcpToolText(res))
		}
	}

	// pause / resume 复用现有任务控制路径。
	_, result = callMCPTool(t, h, fullToken, "192.0.2.1:1234", "pause_task", map[string]any{"task_id": task1ID})
	if result.IsError {
		t.Fatalf("pause_task isError: %s", mcpToolText(result))
	}
	var pauseResp map[string]any
	if err := json.Unmarshal([]byte(mcpToolText(result)), &pauseResp); err != nil {
		t.Fatal(err)
	}
	if pauseResp["status"] != "paused" || pauseResp["paused"] != true {
		t.Fatalf("pause result = %+v", pauseResp)
	}
	persisted, err := m.pg.GetTask(task1ID)
	if err != nil || persisted == nil || !persisted.Paused {
		t.Fatalf("pause not persisted: task=%+v err=%v", persisted, err)
	}
	_, result = callMCPTool(t, h, fullToken, "192.0.2.1:1234", "pause_task", map[string]any{"task_id": task1ID})
	if !result.IsError || !strings.Contains(mcpToolText(result), "任务已经暂停") {
		t.Fatalf("second pause result = %+v text=%s", result, mcpToolText(result))
	}
	_, result = callMCPTool(t, h, fullToken, "192.0.2.1:1234", "resume_task", map[string]any{"task_id": task1ID})
	if result.IsError {
		t.Fatalf("resume_task isError: %s", mcpToolText(result))
	}
	persisted, err = m.pg.GetTask(task1ID)
	if err != nil || persisted == nil || persisted.Paused {
		t.Fatalf("resume not persisted: task=%+v err=%v", persisted, err)
	}

	// add_task_hint 复用现有 AddHintTool，写入真实 hint 节点。
	_, result = callMCPTool(t, h, fullToken, "192.0.2.1:1234", "add_task_hint", map[string]any{
		"task_id": task1ID,
		"text":    "重点检查认证接口",
	})
	if result.IsError {
		t.Fatalf("add_task_hint isError: %s", mcpToolText(result))
	}
	if !strings.Contains(mcpToolText(result), "hint added:") {
		t.Fatalf("add_task_hint receipt = %s", mcpToolText(result))
	}
	hints, err := task1.Store.ListByKind(db.KindHint, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundHint := false
	for _, hint := range hints {
		var payload struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(hint.Payload, &payload)
		if payload.Text == "重点检查认证接口" {
			foundHint = true
		}
	}
	if !foundHint {
		t.Fatalf("hint not persisted: %+v", hints)
	}
	_, result = callMCPTool(t, h, fullToken, "192.0.2.1:1234", "add_task_hint", map[string]any{"task_id": task1ID, "text": "  "})
	if !result.IsError {
		t.Fatal("empty hint text should fail")
	}

	// 任务范围限制拒绝跨任务控制/提示。
	restricted, _ := createTestMCPToken(t, m, "restricted-control", []string{db.MCPScopeTaskControl}, []int64{task1ID}, nil)
	for _, tool := range []string{"pause_task", "resume_task", "add_task_hint"} {
		args := map[string]any{"task_id": task2ID}
		if tool == "add_task_hint" {
			args["text"] = "x"
		}
		resp, _ := callMCPTool(t, h, restricted, "192.0.2.1:1234", tool, args)
		if resp.Error == nil || resp.Error.Code != -32003 {
			t.Fatalf("%s cross-task response = %+v", tool, resp)
		}
	}
	other, err := m.pg.GetTask(task2ID)
	if err != nil || other == nil || other.Paused {
		t.Fatalf("cross-task pause mutated task2: %+v err=%v", other, err)
	}

	// 每令牌创建限速：10 次成功，第 11 次拒绝。
	createOnly, createTok := createTestMCPToken(t, m, "create-rate", []string{db.MCPScopeTaskCreate}, nil, nil)
	var createdIDs []int64
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_ = m.pg.DeleteTask(id)
		}
	})
	for i := range mcpCreateLimitPerMin {
		_, res := callMCPTool(t, h, createOnly, "192.0.2.1:1234", "create_task", map[string]any{
			"description":     fmt.Sprintf("rate task %d", i),
			"goal":            "rate",
			"engagement_type": "benchmark",
		})
		if res.IsError {
			t.Fatalf("create #%d failed: %s", i, mcpToolText(res))
		}
		var out struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal([]byte(mcpToolText(res)), &out)
		if id, err := strconv.ParseInt(out.ID, 10, 64); err == nil && id > 0 {
			createdIDs = append(createdIDs, id)
		}
	}
	_, res := callMCPTool(t, h, createOnly, "192.0.2.1:1234", "create_task", map[string]any{
		"description": "rate task over", "goal": "rate", "engagement_type": "benchmark",
	})
	if !res.IsError || !strings.Contains(mcpToolText(res), "频繁") {
		t.Fatalf("11th create should be rate limited, got %+v text=%s", res, mcpToolText(res))
	}
	audits, err := m.pg.ListMCPAudits(500)
	if err != nil {
		t.Fatal(err)
	}
	rateSeen := false
	for _, audit := range audits {
		if audit.TokenID == createTok.ID && audit.Tool == "create_task" && audit.Status == "rate_limited" && !audit.Allowed {
			rateSeen = true
		}
	}
	if !rateSeen {
		t.Fatal("rate-limited create was not audited")
	}
	// 管理员/其它令牌的创建不受该令牌限速影响：完整令牌仍能创建。
	_, result = callMCPTool(t, h, fullToken, "192.0.2.1:1234", "create_task", map[string]any{
		"description": "other token create", "goal": "independent", "engagement_type": "benchmark",
	})
	if result.IsError {
		t.Fatalf("other token create unexpectedly limited: %s", mcpToolText(result))
	}
	var otherOut struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(mcpToolText(result)), &otherOut)
	if id, err := strconv.ParseInt(otherOut.ID, 10, 64); err == nil && id > 0 {
		createdIDs = append(createdIDs, id)
	}

	// 审计包含 create_task 的 task_id 与成功后状态。
	audits, err = m.pg.ListMCPAudits(500)
	if err != nil {
		t.Fatal(err)
	}
	foundCreateAudit := false
	for _, audit := range audits {
		if audit.TokenID == fullTok.ID && audit.Tool == "create_task" && audit.TaskID == createdID && audit.Allowed && audit.Status == "ok" {
			foundCreateAudit = true
		}
	}
	if !foundCreateAudit {
		t.Fatal("successful create_task audit missing task_id/status")
	}
}

func TestMCPHTTPClientIntegration(t *testing.T) {
	_, m, h := newMCPTestSetup(t)
	task, _ := createTestTask(t, m, "client integration", "verify mcphttp")
	token, _ := createTestMCPToken(t, m, "http-client", []string{db.MCPScopeRead}, nil, nil)

	ts := httptest.NewServer(h)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := mcphttp.New(ctx, "artex", ts.URL+"/mcp", map[string]string{
		"Authorization": "Bearer " + token,
	}, false)
	if err != nil {
		t.Fatalf("mcphttp.New: %v", err)
	}
	defer client.Close()

	tools, err := client.Tools(ctx)
	if err != nil {
		t.Fatalf("mcphttp Tools: %v", err)
	}
	toolNames := map[string]bool{}
	for _, tool := range tools {
		toolNames[tool.Name()] = true
	}
	for _, want := range []string{"mcp__artex__list_tasks", "mcp__artex__get_task", "mcp__artex__list_findings"} {
		if !toolNames[want] {
			t.Fatalf("tools missing %s: %v", want, toolNames)
		}
	}
	if toolNames["mcp__artex__create_task"] || toolNames["mcp__artex__pause_task"] {
		t.Fatalf("read-only client saw forbidden tools: %v", toolNames)
	}

	text, err := client.Call(ctx, "list_tasks", map[string]any{"limit": 10})
	if err != nil {
		t.Fatalf("client list_tasks: %v", err)
	}
	if !strings.Contains(text, task.ID) {
		t.Fatalf("list_tasks output missing task %s: %s", task.ID, text)
	}
	text, err = client.Call(ctx, "get_task", map[string]any{"task_id": task.ID})
	if err != nil {
		t.Fatalf("client get_task: %v", err)
	}
	if !strings.Contains(text, `"id":"`+task.ID+`"`) {
		t.Fatalf("get_task output = %s", text)
	}
	if _, err := client.Call(ctx, "create_task", map[string]any{
		"description": "denied", "goal": "denied", "engagement_type": "benchmark",
	}); err == nil {
		t.Fatal("read-only token create_task should fail")
	}
}
