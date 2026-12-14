package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func channelRequest(t *testing.T, method, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, "/api/tasks/1/channels", strings.NewReader(body))
	return req
}

func TestTaskChannelsInventoryAndAudit(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("cleanup inventory", "fixture", db.TaskCreateOptions{EngagementType: db.EngagementBenchmark})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}

	call := func(handler func(http.ResponseWriter, *http.Request), req *http.Request) (int, map[string]any) {
		t.Helper()
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		handler(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	req := channelRequest(t, http.MethodPost,
		`{"kind":"account","name":"qa-user","state":"active","location":"target /admin/users","cleanup_required":true,"cleanup_note":"删除测试账号","operator":"alice","reason":"创建测试账号"}`)
	code, out := call(s.upsertTaskChannel, req)
	if code != http.StatusOK {
		t.Fatalf("create channel: %d %v", code, out)
	}
	if channel, _ := out["channel"].(map[string]any); channel == nil || channel["name"] != "qa-user" {
		t.Fatalf("create response = %v", out)
	}

	code, out = call(s.taskChannels, channelRequest(t, http.MethodGet, ""))
	if code != http.StatusOK || out["total"] != float64(1) {
		t.Fatalf("list channels: %d %v", code, out)
	}
	summary, _ := out["summary"].(map[string]any)
	if summary["cleanup_required"] != float64(1) || summary["cleaned"] != float64(0) {
		t.Fatalf("summary = %v", summary)
	}

	req = channelRequest(t, http.MethodPost,
		`{"kind":"account","name":"qa-user","state":"cleaned","note":"已删除","operator":"bob","reason":"人工确认清理"}`)
	code, out = call(s.setTaskChannelState, req)
	if code != http.StatusOK {
		t.Fatalf("clean channel: %d %v", code, out)
	}
	channel, _ := out["channel"].(map[string]any)
	if channel["state"] != "cleaned" || channel["cleanup_required"] != false {
		t.Fatalf("cleaned channel = %v", channel)
	}

	code, out = call(s.taskChannels, channelRequest(t, http.MethodGet, ""))
	summary, _ = out["summary"].(map[string]any)
	if code != http.StatusOK || summary["cleanup_required"] != float64(0) || summary["cleaned"] != float64(1) {
		t.Fatalf("cleaned summary: %d %v", code, out)
	}

	code, out = call(s.taskPolicyChanges, channelRequest(t, http.MethodGet, ""))
	changes, _ := out["changes"].([]any)
	if code != http.StatusOK || len(changes) != 2 {
		t.Fatalf("policy changes: %d %v", code, out)
	}
	latest, _ := changes[0].(map[string]any)
	if latest["kind"] != "channel_cleanup" || latest["operator"] != "bob" || latest["reason"] != "人工确认清理" {
		t.Fatalf("latest audit = %v", latest)
	}

	req = channelRequest(t, http.MethodPost, `{"kind":"account","name":"qa-user","state":"cleaned","operator":"bob"}`)
	if code, _ = call(s.setTaskChannelState, req); code != http.StatusBadRequest {
		t.Fatalf("missing reason status = %d", code)
	}
	req = channelRequest(t, http.MethodPost, `{"kind":"account","name":"missing","state":"cleaned","reason":"确认"}`)
	if code, _ = call(s.setTaskChannelState, req); code != http.StatusNotFound {
		t.Fatalf("missing channel status = %d", code)
	}
}

func TestTaskChannelsRejectDuplicateRegistrationAndRestoreCleanup(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("cleanup duplicate", "fixture", db.TaskCreateOptions{EngagementType: db.EngagementBenchmark})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}

	call := func(handler func(http.ResponseWriter, *http.Request), req *http.Request) (int, map[string]any) {
		t.Helper()
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		handler(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	create := `{"kind":"account","name":"ops-user","state":"cleanup_required","cleanup_required":true,"operator":"alice","reason":"登记测试账号"}`
	if code, out := call(s.upsertTaskChannel, channelRequest(t, http.MethodPost, create)); code != http.StatusOK {
		t.Fatalf("create channel: %d %v", code, out)
	}
	duplicate := `{"kind":"account","name":"ops-user","state":"active","cleanup_required":false,"operator":"mallory","reason":"覆盖待清理状态"}`
	if code, out := call(s.upsertTaskChannel, channelRequest(t, http.MethodPost, duplicate)); code != http.StatusConflict {
		t.Fatalf("duplicate registration status = %d body=%v, want 409", code, out)
	}
	code, out := call(s.taskChannels, channelRequest(t, http.MethodGet, ""))
	summary, _ := out["summary"].(map[string]any)
	if code != http.StatusOK || summary["cleanup_required"] != float64(1) {
		t.Fatalf("inventory after duplicate: %d %v", code, out)
	}

	cleaned := `{"kind":"account","name":"ops-user","state":"cleaned","note":"已删除","operator":"alice","reason":"人工确认清理"}`
	if code, out := call(s.setTaskChannelState, channelRequest(t, http.MethodPost, cleaned)); code != http.StatusOK {
		t.Fatalf("clean channel: %d %v", code, out)
	}
	if code, out := call(s.upsertTaskChannel, channelRequest(t, http.MethodPost, duplicate)); code != http.StatusConflict {
		t.Fatalf("registration over cleaned row status = %d body=%v, want 409", code, out)
	}

	reopened := `{"kind":"account","name":"ops-user","state":"active","note":"重新启用","operator":"alice","reason":"恢复测试账号"}`
	code, out = call(s.setTaskChannelState, channelRequest(t, http.MethodPost, reopened))
	channel, _ := out["channel"].(map[string]any)
	if code != http.StatusOK || channel["state"] != "active" || channel["cleanup_required"] != true {
		t.Fatalf("re-enable channel: %d %v", code, out)
	}
	code, out = call(s.taskChannels, channelRequest(t, http.MethodGet, ""))
	summary, _ = out["summary"].(map[string]any)
	if code != http.StatusOK || summary["cleanup_required"] != float64(1) || summary["cleaned"] != float64(0) {
		t.Fatalf("inventory after re-enable: %d %v", code, out)
	}
}

func TestTaskProgramProfileEndpointReturnsPolicyForBoundaryTab(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("boundary profile", "fixture", db.TaskCreateOptions{EngagementType: db.EngagementSRC})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}

	for _, path := range []string{"/program-profile", "/authorized-cidrs", "/policy-changes", "/channels"} {
		req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+path, nil)
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		var handler func(http.ResponseWriter, *http.Request)
		switch path {
		case "/program-profile":
			handler = s.taskProgramProfile
		case "/authorized-cidrs":
			handler = s.taskAuthorizedCIDRs
		case "/policy-changes":
			handler = s.taskPolicyChanges
		case "/channels":
			handler = s.taskChannels
		}
		handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d body=%s", path, rec.Code, rec.Body.String())
		}
	}
}
