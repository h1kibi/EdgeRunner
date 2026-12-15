package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

type sessionAPI struct {
	ID            int64      `json:"id"`
	TaskID        int64      `json:"task_id"`
	Name          string     `json:"name"`
	Role          string     `json:"role"`
	Tenant        string     `json:"tenant"`
	CredentialID  *int64     `json:"credential_id"`
	ExpiresAt     *time.Time `json:"expires_at"`
	State         string     `json:"state"`
	CookieFile    string     `json:"cookie_file"`
	CookiePresent bool       `json:"cookie_present"`
	Operator      string     `json:"operator"`
	Reason        string     `json:"reason"`
}

type sessionEnvelope struct {
	Session sessionAPI `json:"session"`
}

type sessionListEnvelope struct {
	Sessions []sessionAPI `json:"sessions"`
}

func sessionRequest(t *testing.T, s *Server, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func sessionTestServer(t *testing.T) (*Server, *Manager, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	wireHTTPConfigFor(m)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		wireHTTPConfigFor(nil)
		_ = m.Close()
	})
	return s, m, token
}

func createSessionTestTask(t *testing.T, m *Manager) (*Task, int64) {
	t.Helper()
	task, err := m.CreateTask("session api", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	if err := m.pg.QueryRow(`SELECT id FROM tasks WHERE id::text=$1`, task.ID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task, taskID
}

func TestTaskSessionAPIInjectListUpdateAndInvalidate(t *testing.T) {
	s, m, token := sessionTestServer(t)
	task, taskID := createSessionTestTask(t, m)
	otherTask, _ := createSessionTestTask(t, m)
	var credentialID, otherCredentialID int64
	if err := m.pg.QueryRow(`INSERT INTO task_credentials(task_id, role, kind, secret_cipher)
VALUES($1,'user','password',$2) RETURNING id`, taskID, []byte{1}).Scan(&credentialID); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`INSERT INTO task_credentials(task_id, role, kind, secret_cipher)
VALUES($1,'user','password',$2) RETURNING id`, otherTask.ID, []byte{2}).Scan(&otherCredentialID); err != nil {
		t.Fatal(err)
	}
	base := "/api/tasks/" + task.ID + "/sessions"
	const cookieSecret = "operator-cookie-secret-6f1c"
	future := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)

	// Create with Cookie header + metadata.
	rec := sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "admin", "role": "admin", "tenant": "acme", "credential_id": credentialID,
		"expires_at": future, "operator": "alice", "reason": "人工登录注入",
		"cookie": "sid=" + cookieSecret + "; theme=dark", "domain": "example.com",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create session status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), cookieSecret) {
		t.Fatalf("create response leaked cookie value: %s", rec.Body.String())
	}
	var created sessionEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Session.Name != "admin" || created.Session.Role != "admin" || created.Session.Tenant != "acme" ||
		created.Session.State != "active" || !created.Session.CookiePresent ||
		created.Session.CredentialID == nil || *created.Session.CredentialID != credentialID ||
		created.Session.CookieFile != "cookies/admin.cookies" ||
		created.Session.Operator != sharedAdminAuditLabel {
		t.Fatalf("created session = %+v", created.Session)
	}

	cookieDir := filepath.Join(m.dir, "tasks", task.ID, "cookies")
	cookiePath := filepath.Join(cookieDir, "admin.cookies")
	raw, err := os.ReadFile(cookiePath)
	if err != nil {
		t.Fatalf("cookie file not written: %v", err)
	}
	text := string(raw)
	if !strings.HasPrefix(text, "# Netscape HTTP Cookie File") ||
		!strings.Contains(text, "example.com\tFALSE\t/\tFALSE\t0\tsid\t"+cookieSecret) ||
		!strings.Contains(text, "example.com\tFALSE\t/\tFALSE\t0\ttheme\tdark") {
		t.Fatalf("unexpected cookie file:\n%s", text)
	}
	if info, err := os.Stat(cookiePath); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("cookie file mode=%o, want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(cookieDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".cookies-") {
			t.Fatalf("atomic write left temporary file %q", entry.Name())
		}
	}

	// List never returns cookie contents or values.
	rec = sessionRequest(t, s, token, http.MethodGet, base, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), cookieSecret) {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list sessionListEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Sessions) != 1 || list.Sessions[0].Name != "admin" || !list.Sessions[0].CookiePresent {
		t.Fatalf("list sessions = %+v", list.Sessions)
	}

	// Metadata-only update preserves the existing cookie file.
	beforeContent := text
	rec = sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "admin", "role": "ordinary", "tenant": "acme-2", "credential_id": credentialID,
		"expires_at": future, "operator": "alice", "reason": "调整会话元数据",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("metadata update status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated sessionEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Session.Role != "ordinary" || updated.Session.Tenant != "acme-2" || !updated.Session.CookiePresent {
		t.Fatalf("updated session = %+v", updated.Session)
	}
	raw, err = os.ReadFile(cookiePath)
	if err != nil || string(raw) != beforeContent {
		t.Fatalf("metadata update changed cookie file: err=%v content=\n%s", err, raw)
	}

	// Netscape cookies.txt input and expiry derivation.
	past := time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Format(time.RFC3339)
	rec = sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "netscape", "role": "tenant", "tenant": "beta",
		"cookies": "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tFALSE\t0\tnid\tnetscape-secret-2b8d\n",
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "netscape-secret-2b8d") {
		t.Fatalf("netscape create status=%d body=%s", rec.Code, rec.Body.String())
	}
	raw, err = os.ReadFile(filepath.Join(cookieDir, "netscape.cookies"))
	if err != nil || !strings.Contains(string(raw), ".example.com\tTRUE\t/\tFALSE\t0\tnid\tnetscape-secret-2b8d") {
		t.Fatalf("netscape file err=%v content=\n%s", err, raw)
	}
	// Replacing an existing session cookie uses atomic rename over the old file.
	rec = sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "netscape", "role": "tenant", "tenant": "beta", "reason": "更新 Cookie",
		"cookie": "nid=netscape-secret-new-77c1", "domain": "example.com",
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "netscape-secret-new-77c1") {
		t.Fatalf("replace cookie status=%d body=%s", rec.Code, rec.Body.String())
	}
	raw, err = os.ReadFile(filepath.Join(cookieDir, "netscape.cookies"))
	if err != nil || !strings.Contains(string(raw), "example.com\tFALSE\t/\tFALSE\t0\tnid\tnetscape-secret-new-77c1") ||
		strings.Contains(string(raw), "netscape-secret-2b8d") {
		t.Fatalf("replaced cookie file err=%v content=\n%s", err, raw)
	}
	rec = sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "expired", "cookies": "example.com\tFALSE\t/\tFALSE\t0\teid\texpired-secret\n",
		"expires_at": past,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expired create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var expired sessionEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &expired); err != nil {
		t.Fatal(err)
	}
	if expired.Session.State != "expired" {
		t.Fatalf("expired session state=%q, want expired", expired.Session.State)
	}

	// Task isolation: other task lists nothing and can reuse the same name.
	otherBase := "/api/tasks/" + otherTask.ID + "/sessions"
	rec = sessionRequest(t, s, token, http.MethodGet, otherBase, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("other task list status=%d", rec.Code)
	}
	var otherList sessionListEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &otherList); err != nil {
		t.Fatal(err)
	}
	if len(otherList.Sessions) != 0 {
		t.Fatalf("other task saw sessions: %+v", otherList.Sessions)
	}
	rec = sessionRequest(t, s, token, http.MethodPost, otherBase, map[string]any{
		"name": "admin", "role": "other", "reason": "独立任务同名会话",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("other task same-name create status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Invalid inputs return 400 and write no file.
	badCases := []struct {
		name string
		body map[string]any
	}{
		{"name none", map[string]any{"name": "none", "cookie": "sid=1", "domain": "example.com"}},
		{"name traversal", map[string]any{"name": "../x", "cookie": "sid=1", "domain": "example.com"}},
		{"name slash", map[string]any{"name": "a/b", "cookie": "sid=1", "domain": "example.com"}},
		{"cookie newline", map[string]any{"name": "bad1", "cookie": "sid=1\nX: y", "domain": "example.com"}},
		{"cookie control", map[string]any{"name": "bad2", "cookie": "sid=1\x01", "domain": "example.com"}},
		{"missing domain", map[string]any{"name": "bad3", "cookie": "sid=1"}},
		{"malformed pair", map[string]any{"name": "bad4", "cookie": "broken", "domain": "example.com"}},
		{"both inputs", map[string]any{"name": "bad5", "cookie": "sid=1", "domain": "example.com", "cookies": "example.com\tFALSE\t/\tFALSE\t0\tsid\t1"}},
		{"malformed netscape", map[string]any{"name": "bad6", "cookies": "not-a-cookie-row"}},
		{"bad domain", map[string]any{"name": "bad7", "cookie": "sid=1", "domain": "bad/domain"}},
		{"cross task credential", map[string]any{"name": "bad8", "credential_id": otherCredentialID}},
		{"bad expires", map[string]any{"name": "bad9", "expires_at": "not-a-time"}},
	}
	for _, tc := range badCases {
		rec = sessionRequest(t, s, token, http.MethodPost, base, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
	for _, name := range []string{"bad1.cookies", "bad5.cookies", "bad9.cookies"} {
		if _, err := os.Stat(filepath.Join(cookieDir, name)); !os.IsNotExist(err) {
			t.Fatalf("invalid input wrote cookie file %s", name)
		}
	}

	// Invalidate removes the file, keeps metadata, and records audit without secrets.
	rec = sessionRequest(t, s, token, http.MethodPost, base+"/admin/invalidate", map[string]any{
		"operator": "bob", "reason": "检测到会话退出",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("invalidate status=%d body=%s", rec.Code, rec.Body.String())
	}
	var invalidated sessionEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &invalidated); err != nil {
		t.Fatal(err)
	}
	if invalidated.Session.State != "invalidated" || invalidated.Session.CookiePresent || invalidated.Session.Reason != "检测到会话退出" {
		t.Fatalf("invalidated session = %+v", invalidated.Session)
	}
	if _, err := os.Stat(cookiePath); !os.IsNotExist(err) {
		t.Fatalf("invalidate left cookie file: %v", err)
	}
	rec = sessionRequest(t, s, token, http.MethodGet, base, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), cookieSecret) {
		t.Fatalf("list after invalidate status=%d body=%s", rec.Code, rec.Body.String())
	}
	var afterList sessionListEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &afterList); err != nil {
		t.Fatal(err)
	}
	adminState := ""
	adminPresent := true
	for _, item := range afterList.Sessions {
		if item.Name == "admin" {
			adminState = item.State
			adminPresent = item.CookiePresent
		}
	}
	if adminState != "invalidated" || adminPresent {
		t.Fatalf("admin after invalidate state=%q present=%v", adminState, adminPresent)
	}
	rec = sessionRequest(t, s, token, http.MethodPost, base+"/missing/invalidate", map[string]any{"reason": "x"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("invalidate missing status=%d body=%s", rec.Code, rec.Body.String())
	}

	var rawRow string
	if err := m.pg.QueryRow(`SELECT row_to_json(task_sessions)::text FROM task_sessions WHERE task_id=$1 AND name='admin'`, taskID).Scan(&rawRow); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawRow, cookieSecret) {
		t.Fatalf("task_sessions row stored cookie content: %s", rawRow)
	}
	changes, err := m.pg.ListTaskPolicyChanges(taskID, 50)
	if err != nil || len(changes) == 0 {
		t.Fatalf("policy changes = %+v err=%v", changes, err)
	}
	sawInventory, sawInvalidate := false, false
	for _, change := range changes {
		if change.Kind == "session_inventory" {
			sawInventory = true
		}
		if change.Kind == "session_invalidate" {
			sawInvalidate = true
		}
		joined := strings.Join(change.Before, "\n") + strings.Join(change.After, "\n") + change.Reason
		if strings.Contains(joined, cookieSecret) || strings.Contains(joined, "netscape-secret-2b8d") {
			t.Fatalf("audit leaked cookie value: %+v", change)
		}
		if change.Reason == "人工登录注入" && !strings.Contains(joined, "会话 admin") {
			t.Fatalf("audit missing Chinese session summary: %+v", change)
		}
	}
	if !sawInventory || !sawInvalidate {
		t.Fatalf("missing session audit kinds: %+v", changes)
	}
}

func TestTaskSessionAPIHTTPRequestReuseAndStateGuard(t *testing.T) {
	s, m, token := sessionTestServer(t)
	task, taskID := createSessionTestTask(t, m)
	base := "/api/tasks/" + task.ID + "/sessions"

	var hits int
	var seenCookie string
	mux := http.NewServeMux()
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		hits++
		if cookie, err := r.Cookie("sid"); err == nil {
			seenCookie = cookie.Value
		}
		io.WriteString(w, "ok")
	})
	target := httptest.NewServer(mux)
	defer target.Close()

	rec := sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "web", "role": "admin", "reason": "注入 web 会话",
		"cookie": "sid=web-secret-8a2", "domain": "127.0.0.1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create web session status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "expired", "reason": "已过期会话",
		"cookies":    "127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\texpired-secret\n",
		"expires_at": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create expired session status=%d body=%s", rec.Code, rec.Body.String())
	}

	cookieDir := filepath.Join(m.dir, "tasks", task.ID, "cookies")
	tool := agent.NewHTTPRequestTool(agent.HTTPRequestConfig{TaskID: taskID, CookieDir: cookieDir})
	call := func(session string) (string, bool) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"url": target.URL + "/check", "session": session})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tool.Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("http_request transport error: %v", err)
		}
		return res.Flatten(), res.IsError
	}

	text, isErr := call("web")
	if isErr || !strings.Contains(text, "HTTP 200") {
		t.Fatalf("injected session http_request failed: isErr=%v text=%s", isErr, text)
	}
	if hits != 1 || seenCookie != "web-secret-8a2" {
		t.Fatalf("injected cookie not sent: hits=%d seen=%q", hits, seenCookie)
	}
	if strings.Contains(text, "web-secret-8a2") {
		t.Fatalf("http_request result leaked cookie value: %s", text)
	}

	// Expired metadata refuses before sending.
	text, isErr = call("expired")
	if !isErr || !strings.Contains(text, "已过期") {
		t.Fatalf("expired session guard = isErr=%v text=%s", isErr, text)
	}
	if hits != 1 {
		t.Fatalf("expired session sent request: hits=%d", hits)
	}

	// Invalidate deletes the cookie file and refuses further http_request use.
	rec = sessionRequest(t, s, token, http.MethodPost, base+"/web/invalidate", map[string]any{"reason": "退出登录"})
	if rec.Code != http.StatusOK {
		t.Fatalf("invalidate web status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(cookieDir, "web.cookies")); !os.IsNotExist(err) {
		t.Fatalf("invalidated cookie file still exists: %v", err)
	}
	text, isErr = call("web")
	if !isErr || !strings.Contains(text, "已失效") {
		t.Fatalf("invalidated session guard = isErr=%v text=%s", isErr, text)
	}
	if hits != 1 {
		t.Fatalf("invalidated session sent request: hits=%d", hits)
	}

	// Re-injecting a cookie reactivates the session and sends the new value.
	rec = sessionRequest(t, s, token, http.MethodPost, base, map[string]any{
		"name": "web", "role": "admin", "reason": "重新注入",
		"cookie": "sid=web-secret-new", "domain": "127.0.0.1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("reinject web status=%d body=%s", rec.Code, rec.Body.String())
	}
	text, isErr = call("web")
	if isErr || !strings.Contains(text, "HTTP 200") || hits != 2 || seenCookie != "web-secret-new" {
		t.Fatalf("reactivated session failed: isErr=%v hits=%d seen=%q text=%s", isErr, hits, seenCookie, text)
	}

	// Existence checks use task scope.
	if _, err := m.pg.GetTaskSession(taskID, "missing"); err == nil || !strings.Contains(fmt.Sprint(err), "会话不存在") {
		t.Fatalf("missing session lookup err=%v", err)
	}
}
