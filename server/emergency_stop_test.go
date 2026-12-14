package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEmergencyStopLatchesToolsAndKeepsCleanupChecklist(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("emergency stop", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if _, err := m.pg.UpsertTaskChannel(db.TaskChannel{
		TaskID: taskID, Kind: "bridge_file", Name: "shell.php", State: "active",
		Location: "/uploads/shell.php", CleanupRequired: true,
		CleanupNote: "删除目标侧上传文件",
	}); err != nil {
		t.Fatal(err)
	}

	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	defer stopAllServerTasks(s, m)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(payload any) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/control", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	guardBlocks := func() (bool, string) {
		t.Helper()
		input := []byte(`{"command":"id"}`)
		blocked, message, err := task.Guard.Hooks().PreToolUse(context.Background(), "Bash", input)
		if err != nil {
			t.Fatal(err)
		}
		return blocked, message
	}

	// A reason is required: an emergency stop without one cannot be reviewed.
	if rec := request(map[string]any{"action": "emergency_stop"}); rec.Code != http.StatusConflict {
		t.Fatalf("reasonless emergency stop status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec := request(map[string]any{
		"action": "emergency_stop", "operator": "oncall", "reason": "测试误触生产订单写接口",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("emergency stop status=%d body=%s", rec.Code, rec.Body.String())
	}
	var stopped taskControlResult
	if err := json.Unmarshal(rec.Body.Bytes(), &stopped); err != nil {
		t.Fatal(err)
	}
	if !stopped.EmergencyStopped || stopped.Status != "done" || stopped.FinishReason != "emergency_stopped" {
		t.Fatalf("unexpected emergency response: %+v", stopped)
	}
	if len(stopped.Cleanup) != 1 || stopped.Cleanup[0].Name != "shell.php" || stopped.Cleanup[0].State != "cleanup_required" {
		t.Fatalf("cleanup checklist = %+v", stopped.Cleanup)
	}

	// The checklist must survive a page reload, which only has the task id.
	cleanupReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/cleanup", nil)
	cleanupReq.Header.Set("Authorization", "Bearer "+token)
	cleanupRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(cleanupRec, cleanupReq)
	if cleanupRec.Code != http.StatusOK {
		t.Fatalf("cleanup endpoint status=%d body=%s", cleanupRec.Code, cleanupRec.Body.String())
	}
	var persistedCleanup taskCleanupResponse
	if err := json.Unmarshal(cleanupRec.Body.Bytes(), &persistedCleanup); err != nil {
		t.Fatal(err)
	}
	if len(persistedCleanup.Cleanup) != 1 || persistedCleanup.Cleanup[0].Name != "shell.php" {
		t.Fatalf("persisted cleanup checklist = %+v", persistedCleanup)
	}
	if persistedCleanup.CleanupIncomplete {
		t.Fatalf("complete cleanup inventory reported incomplete: %+v", persistedCleanup)
	}

	blocked, message := guardBlocks()
	if !blocked || !strings.Contains(message, "紧急停止") || !strings.Contains(message, "测试误触生产订单写接口") {
		t.Fatalf("guard did not block after emergency stop: blocked=%v message=%q", blocked, message)
	}
	if allowed, reason := m.checkEgressAllowed(taskID, "app.example.test", nil); allowed || !strings.Contains(reason, "紧急停止") {
		t.Fatalf("egress gate allowed a request after emergency stop: allowed=%v reason=%q", allowed, reason)
	}
	if lifecycle := task.lifecycleSnapshot(); !lifecycle.EmergencyStopped || lifecycle.FinishReason != "emergency_stopped" {
		t.Fatalf("task lifecycle = %+v", lifecycle)
	}
	channels, err := m.pg.ListTaskChannels(taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(channels) != 1 || channels[0].State != "cleanup_required" || !channels[0].CleanupRequired {
		t.Fatalf("channel after emergency stop = %+v", channels)
	}
	change, err := m.pg.LatestTaskPolicyChange(taskID, "emergency_stop")
	if err != nil || change == nil {
		t.Fatalf("emergency policy record: %+v err=%v", change, err)
	}
	if change.Operator != sharedAdminAuditLabel || !strings.Contains(change.Reason, "生产订单") {
		t.Fatalf("policy record = %+v", change)
	}
	if len(change.After) != 1 || !strings.Contains(change.After[0], "shell.php") {
		t.Fatalf("policy cleanup list = %+v", change.After)
	}

	// Restart simulation: the in-memory latch is rebuilt from the audit record.
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.EmergencyStopped = false
		state.EmergencyReason = ""
		state.EmergencyOperator = ""
	})
	m.applyPersistedEmergencyStop(task)
	if lifecycle := task.lifecycleSnapshot(); !lifecycle.EmergencyStopped ||
		lifecycle.EmergencyOperator != sharedAdminAuditLabel || lifecycle.EmergencyReason == "" {
		t.Fatalf("persisted stop not restored: %+v", lifecycle)
	}

	rec = request(map[string]any{
		"action": "clear_emergency_stop", "operator": "oncall", "reason": "现场已确认无残留，复核授权后人工恢复调查",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lifecycle := task.lifecycleSnapshot(); lifecycle.EmergencyStopped {
		t.Fatalf("latch still active after clear: %+v", lifecycle)
	}
	if blocked, message := guardBlocks(); blocked {
		t.Fatalf("guard still blocked after clear: %s", message)
	}
	cleared, err := m.pg.LatestTaskPolicyChange(taskID, "emergency_stop_cleared")
	if err != nil || cleared == nil || cleared.Operator != sharedAdminAuditLabel {
		t.Fatalf("clear policy record = %+v err=%v", cleared, err)
	}

	// The clear record is newer than the stop, so a reload must not revive the
	// latch from the older emergency_stop row.
	m.applyPersistedEmergencyStop(task)
	if lifecycle := task.lifecycleSnapshot(); lifecycle.EmergencyStopped {
		t.Fatal("reload revived a cleared emergency stop")
	}

	// A terminal task can still need an emergency latch: its main Agent
	// conversation remains usable after the task finished and could issue tools.
	rec = request(map[string]any{
		"action": "emergency_stop", "operator": "oncall", "reason": "终态任务仍需封停自动工具",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("terminal emergency stop status=%d body=%s", rec.Code, rec.Body.String())
	}
	if blocked, message := guardBlocks(); !blocked {
		t.Fatalf("terminal task emergency stop did not block tools: %s", message)
	}
	if rec = request(map[string]any{
		"action": "clear_emergency_stop", "operator": "oncall", "reason": "确认终态任务无残留动作",
	}); rec.Code != http.StatusOK {
		t.Fatalf("terminal clear status=%d body=%s", rec.Code, rec.Body.String())
	}
}
