package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newWorkspaceTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{m: &Manager{dir: t.TempDir()}}
}

func workspaceRequest(method, target, body string) *http.Request {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestWorkspaceListEmptyRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	s := &Server{m: &Manager{dir: root}}
	rec := httptest.NewRecorder()
	s.wsList(rec, workspaceRequest(http.MethodGet, "/api/workspace/list", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 0 {
		t.Fatalf("fresh workspace listed %d entries", len(out.Entries))
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("workspace root was not created: %v", err)
	}
}

func TestWorkspaceWriteReadUnderData(t *testing.T) {
	s := newWorkspaceTestServer(t)
	body := `{"path":"tasks/123/note.txt","content":"hello"}`

	rec := httptest.NewRecorder()
	s.wsWrite(rec, workspaceRequest(http.MethodPost, "/api/workspace/write", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("write status=%d body=%s", rec.Code, rec.Body.String())
	}
	onDisk := filepath.Join(s.m.dir, "tasks", "123", "note.txt")
	data, err := os.ReadFile(onDisk)
	if err != nil || string(data) != "hello" {
		t.Fatalf("file at %s = %q, %v", onDisk, data, err)
	}

	rec = httptest.NewRecorder()
	s.wsRead(rec, workspaceRequest(http.MethodGet, "/api/workspace/read?path=tasks/123/note.txt", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("read status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Content != "hello" {
		t.Fatalf("read content = %q", out.Content)
	}

	rec = httptest.NewRecorder()
	s.wsWrite(rec, workspaceRequest(http.MethodPost, "/api/workspace/write", `{"path":"root-note.txt","content":"root"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("root write status=%d body=%s", rec.Code, rec.Body.String())
	}
	data, err = os.ReadFile(filepath.Join(s.m.dir, "root-note.txt"))
	if err != nil || string(data) != "root" {
		t.Fatalf("root file = %q, %v", data, err)
	}
}

func TestWorkspaceListsDataDirectories(t *testing.T) {
	s := newWorkspaceTestServer(t)
	for _, rel := range []string{"tasks/1", "sessions/conv-1", "transcripts", "_system", "traffic"} {
		if err := os.MkdirAll(filepath.Join(s.m.dir, filepath.FromSlash(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.m.dir, "vault.key"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.wsList(rec, workspaceRequest(http.MethodGet, "/api/workspace/list", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Path    string    `json:"path"`
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Path != "" {
		t.Fatalf("root path = %q", out.Path)
	}
	got := map[string]bool{}
	for _, entry := range out.Entries {
		got[entry.Name] = true
	}
	for _, name := range []string{"tasks", "sessions", "transcripts"} {
		if !got[name] {
			t.Errorf("root listing missing %q", name)
		}
	}
	for _, name := range []string{"_system", "traffic", "vault.key"} {
		if got[name] {
			t.Errorf("root listing exposed protected entry %q", name)
		}
	}
}

func TestWorkspaceRefusesProtectedPaths(t *testing.T) {
	s := newWorkspaceTestServer(t)
	root := s.m.dir
	if err := os.MkdirAll(filepath.Join(root, "123"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "123", "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	protected := []string{
		"../jwt.key",
		"_system/vault.key",
		"traffic/_ca/mitmproxy-ca.pem",
		"123/../../jwt.key",
	}
	handlers := []struct {
		name string
		call func(*Server, http.ResponseWriter, *http.Request)
		req  func(string) *http.Request
	}{
		{"list", (*Server).wsList, func(p string) *http.Request {
			return workspaceRequest(http.MethodGet, "/api/workspace/list?path="+p, "")
		}},
		{"read", (*Server).wsRead, func(p string) *http.Request {
			return workspaceRequest(http.MethodGet, "/api/workspace/read?path="+p, "")
		}},
		{"download", (*Server).wsDownload, func(p string) *http.Request {
			return workspaceRequest(http.MethodGet, "/api/workspace/download?path="+p, "")
		}},
		{"delete", (*Server).wsDelete, func(p string) *http.Request {
			return workspaceRequest(http.MethodDelete, "/api/workspace/delete?path="+p, "")
		}},
	}
	for _, handler := range handlers {
		for _, rel := range protected {
			rec := httptest.NewRecorder()
			handler.call(s, rec, handler.req(rel))
			if rec.Code != http.StatusBadRequest && rec.Code != http.StatusForbidden {
				t.Errorf("%s %q status=%d body=%s", handler.name, rel, rec.Code, rec.Body.String())
			}
			if _, err := os.Stat(filepath.Join(s.m.dir, "jwt.key")); err == nil {
				t.Fatalf("%s recreated a protected file", handler.name)
			}
		}
	}
}
