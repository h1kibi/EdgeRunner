package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestCIDRAndProgramProfileUpdatesShareLivePolicyLock drives both policy writes
// while holding taskStateMu. Each handler must wait for the lock, and after the
// two commits the live task and guard must match the persisted row: a stale
// read-only flag from one update must not survive the other.
func TestCIDRAndProgramProfileUpdatesShareLivePolicyLock(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("policy concurrency", "fixture", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if !task.lifecycleSnapshot().ReadOnly {
		t.Fatal("fixture must start read-only")
	}
	s := &Server{m: m}

	type response struct {
		code int
		body string
	}
	call := func(method, suffix, body string, handler func(http.ResponseWriter, *http.Request), done chan<- response) {
		req := httptest.NewRequest(method, "/api/tasks/"+task.ID+suffix, strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		handler(rec, req)
		done <- response{code: rec.Code, body: rec.Body.String()}
	}

	m.taskStateMu.Lock()
	unlocked := false
	release := func() {
		if !unlocked {
			m.taskStateMu.Unlock()
			unlocked = true
		}
	}
	defer release()

	cidrDone := make(chan response, 1)
	profileDone := make(chan response, 1)
	go call(http.MethodPut, "/authorized-cidrs", `{"cidrs":["10.55.0.0/16"],"reason":"并发授权回归"}`,
		s.setTaskAuthorizedCIDRs, cidrDone)
	go call(http.MethodPut, "/program-profile", `{"profile":{"scope":["app.example"]},"reason":"并发范围回归"}`,
		s.setTaskProgramProfile, profileDone)

	select {
	case got := <-cidrDone:
		t.Fatalf("CIDR update bypassed the live policy lock: status=%d body=%s", got.code, got.body)
	case got := <-profileDone:
		t.Fatalf("program-profile update bypassed the live policy lock: status=%d body=%s", got.code, got.body)
	case <-time.After(150 * time.Millisecond):
	}

	release()
	for name, done := range map[string]chan response{"cidr": cidrDone, "profile": profileDone} {
		select {
		case got := <-done:
			if got.code != http.StatusOK {
				t.Fatalf("%s update status=%d body=%s", name, got.code, got.body)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s update did not finish after releasing the lock", name)
		}
	}

	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := m.pg.GetTask(taskID)
	if err != nil || stored == nil {
		t.Fatalf("stored task = %+v err=%v", stored, err)
	}
	snap := task.lifecycleSnapshot()
	if snap.ReadOnly != stored.ReadOnly || snap.ReadOnlyReason != stored.ReadOnlyReason ||
		strings.Join(snap.ProgramProfile.Scope, ",") != strings.Join(stored.ProgramProfile.Scope, ",") {
		t.Fatalf("live policy diverged from persisted row: live=%+v stored read_only=%v scope=%v",
			snap, stored.ReadOnly, stored.ProgramProfile.Scope)
	}
	if snap.ReadOnly {
		t.Fatalf("authorized updates left the live task read-only: %+v", snap)
	}
	post, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://app.example/orders"})
	if blocked, message, _ := task.Guard.Hooks().PreToolUse(context.Background(), "http_request", post); blocked {
		t.Fatalf("guard kept a stale policy after both updates: %s", message)
	}
}

func TestTaskProgramProfileHTTPUpdatesPolicyAndGuard(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTaskWithOptions("program profile http", "policy fixture", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s := &Server{m: m}
	call := func(method, body string) (*httptest.ResponseRecorder, taskProgramProfileResponse) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/tasks/"+task.ID+"/program-profile", strings.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		if method == http.MethodPut {
			s.setTaskProgramProfile(rec, req)
		} else {
			s.taskProgramProfile(rec, req)
		}
		var payload taskProgramProfileResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &payload)
		return rec, payload
	}

	rec, initial := call(http.MethodGet, "")
	if rec.Code != http.StatusOK || !initial.ReadOnly ||
		len(initial.ProgramProfile.Scope) != 0 || initial.ProgramProfile.RPS != 1 {
		t.Fatalf("initial GET status=%d payload=%+v body=%s", rec.Code, initial, rec.Body.String())
	}

	profile := map[string]any{
		"scope":             []string{"app.example"},
		"services":          []string{"https"},
		"allowed_actions":   []string{"read", "write"},
		"approval_required": []string{"write"},
		"rps":               2,
		"max_concurrency":   3,
		"window_start":      "09:00",
		"window_end":        "18:00",
		"emergency_contact": "soc@example.test",
	}
	body, _ := json.Marshal(map[string]any{
		"profile": profile, "operator": "oncall", "reason": "客户确认测试窗口与服务",
	})
	rec, updated := call(http.MethodPut, string(body))
	if rec.Code != http.StatusOK || updated.ReadOnly || updated.ReadOnlyReason != "" {
		t.Fatalf("PUT status=%d payload=%+v body=%s", rec.Code, updated, rec.Body.String())
	}
	if strings.Join(updated.ProgramProfile.Scope, ",") != "app.example" ||
		updated.ProgramProfile.RPS != 2 || updated.ProgramProfile.MaxConcurrency != 3 {
		t.Fatalf("updated profile = %+v", updated.ProgramProfile)
	}
	if updated.LastChange == nil || updated.LastChange.Operator != "oncall" ||
		!strings.Contains(updated.LastChange.Reason, "测试窗口") {
		t.Fatalf("last change = %+v", updated.LastChange)
	}

	// The live task and its guard must see the new policy without a restart.
	snap := task.lifecycleSnapshot()
	if snap.ReadOnly || strings.Join(snap.ProgramProfile.Scope, ",") != "app.example" {
		t.Fatalf("live task policy = %+v", snap)
	}
	post, _ := json.Marshal(map[string]any{"method": "POST", "url": "https://app.example/orders"})
	blocked, message, _ := task.Guard.Hooks().PreToolUse(context.Background(), "http_request", post)
	if !blocked || !strings.Contains(message, "审批") {
		t.Fatalf("new approval policy did not reach the guard: blocked=%v message=%q", blocked, message)
	}

	for _, bad := range []string{
		`{}`,
		`{"profile":{"scope":["app.example"]},"reason":""}`,
		`{"profile":{"rps":101},"reason":"invalid"}`,
		`{"profile":{"allowed_actions":["read"],"approval_required":["write"]},"reason":"invalid"}`,
	} {
		if rec, _ := call(http.MethodPut, bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT %s: status=%d body=%s", bad, rec.Code, rec.Body.String())
		}
	}
	if rec, current := call(http.MethodGet, ""); rec.Code != http.StatusOK ||
		current.ReadOnly || strings.Join(current.ProgramProfile.Scope, ",") != "app.example" {
		t.Fatalf("invalid PUT changed the profile: status=%d payload=%+v", rec.Code, current)
	}
	if rec, _ := call(http.MethodPut, `{"profile":{},"reason":"x"}`+strings.Repeat(" ", maxProgramProfileBody)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PUT status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec, cleared := call(http.MethodPut, `{"profile":{},"operator":"oncall","reason":"测试结束，撤销授权"}`)
	if rec.Code != http.StatusOK || !cleared.ReadOnly || !cleared.ProgramProfile.IsEmpty() {
		t.Fatalf("clear status=%d payload=%+v body=%s", rec.Code, cleared, rec.Body.String())
	}
	if snap := task.lifecycleSnapshot(); !snap.ReadOnly {
		t.Fatalf("clearing the profile did not restore fail-closed mode: %+v", snap)
	}

	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := m.PG().ListTaskPolicyChanges(taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || changes[0].Kind != "program_profile" || !strings.Contains(changes[0].Reason, "撤销授权") {
		t.Fatalf("policy changes = %+v", changes)
	}

	// An authenticated request binds the audit operator to the token subject; a
	// body field cannot impersonate a different operator.
	body, _ = json.Marshal(map[string]any{
		"profile":  map[string]any{"scope": []string{"app.example"}, "allowed_actions": []string{"read"}},
		"operator": "spoofed", "reason": "身份绑定回归",
	})
	req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/program-profile", strings.NewReader(string(body)))
	req.SetPathValue("id", task.ID)
	req = req.WithContext(context.WithValue(req.Context(), authSubjectContextKey{}, "EdgeRunner"))
	rec = httptest.NewRecorder()
	s.setTaskProgramProfile(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	var bound taskProgramProfileResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &bound); err != nil {
		t.Fatal(err)
	}
	if bound.LastChange == nil || bound.LastChange.Operator != sharedAdminAuditLabel {
		t.Fatalf("audit operator not bound to authenticated subject: %+v", bound.LastChange)
	}
}
