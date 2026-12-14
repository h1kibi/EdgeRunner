package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

func newEmergencyFixture(t *testing.T) (*Manager, *Server, *Task, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("emergency stop regression", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(taskID) })
	dir := t.TempDir()
	s := New(context.Background(), m, dir, dir, dir)
	t.Cleanup(func() { stopAllServerTasks(s, m) })
	return m, s, task, taskID
}

// TestClearEmergencyStopWaitsForStopSerialization pins the shared critical
// section: a clear that runs while the stop path holds concMu must not append
// its audit record or drop the latch first.
func TestClearEmergencyStopWaitsForStopSerialization(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	if _, err := s.emergencyStopTask(task, "oncall", "串行化回归测试"); err != nil {
		t.Fatalf("emergency stop: %v", err)
	}

	s.concMu.Lock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.clearEmergencyStop(task, "oncall", "复核后清除")
		done <- err
	}()
	<-started
	select {
	case err := <-done:
		s.concMu.Unlock()
		t.Fatalf("clear completed without waiting for the stop critical section: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if !task.lifecycleSnapshot().EmergencyStopped {
		s.concMu.Unlock()
		t.Fatal("latch dropped while the clear was waiting")
	}
	s.concMu.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("clear after serialization: %v", err)
	}
	if task.lifecycleSnapshot().EmergencyStopped {
		t.Fatal("latch still active after serialized clear")
	}
	cleared, err := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStopCleared)
	if err != nil || cleared == nil || cleared.Operator != "oncall" {
		t.Fatalf("clear audit record = %+v err=%v", cleared, err)
	}
}

// TestEmergencyStopStatusWriteFailureStillCancelsAndAudits forces only the
// tasks.status update to fail. The stop must still cancel the main Agent turn,
// move channels into the cleanup queue, and append the audit record.
func TestEmergencyStopStatusWriteFailureStillCancelsAndAudits(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	if _, err := m.pg.UpsertTaskChannel(pgdb.TaskChannel{
		TaskID: taskID, Kind: "bridge_file", Name: "shell.php", State: "active",
		Location: "/uploads/shell.php", CleanupRequired: true, CleanupNote: "删除目标侧文件",
	}); err != nil {
		t.Fatal(err)
	}
	const functionName = "artex_test_fail_done_status"
	const triggerName = "artex_test_fail_done_status"
	if _, err := m.pg.Exec(fmt.Sprintf(`
CREATE OR REPLACE FUNCTION %s() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'simulated task status write failure';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE UPDATE ON tasks FOR EACH ROW
WHEN (NEW.id = %d AND NEW.status = 'done')
EXECUTE FUNCTION %s();`, functionName, triggerName, taskID, functionName)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec("DROP TRIGGER IF EXISTS " + triggerName + " ON tasks")
		_, _ = m.pg.Exec("DROP FUNCTION IF EXISTS " + functionName + "()")
	})

	chatCancel := make(chan string, 1)
	s.chatMu.Lock()
	s.chatCancel[task.ID] = func(cause error) {
		if abort, ok := cause.(*agent.AbortCause); ok {
			chatCancel <- abort.Code
			return
		}
		chatCancel <- "other"
	}
	s.chatMu.Unlock()
	t.Cleanup(func() {
		s.chatMu.Lock()
		delete(s.chatCancel, task.ID)
		s.chatMu.Unlock()
	})

	result, err := s.emergencyStopTask(task, "oncall", "状态写入失败回归测试")
	if err == nil || !strings.Contains(err.Error(), "状态写入数据库失败") {
		t.Fatalf("status failure was not reported: %v", err)
	}
	if !result.EmergencyStopped {
		t.Fatalf("emergency stop result = %+v", result)
	}
	if !task.lifecycleSnapshot().EmergencyStopped {
		t.Fatal("latch was not installed when the status write failed")
	}
	select {
	case code := <-chatCancel:
		if code != agent.AbortChatEmergencyStop.Code {
			t.Fatalf("chat cancel cause = %q, want %q", code, agent.AbortChatEmergencyStop.Code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("main Agent turn was not cancelled after the status write failed")
	}
	channels, err := m.pg.ListTaskChannels(taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(channels) != 1 || channels[0].State != "cleanup_required" || !channels[0].CleanupRequired {
		t.Fatalf("channel cleanup was skipped: %+v", channels)
	}
	if len(result.Cleanup) != 1 || result.Cleanup[0].Name != "shell.php" {
		t.Fatalf("cleanup checklist = %+v", result.Cleanup)
	}
	change, err := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStop)
	if err != nil {
		t.Fatal(err)
	}
	if change == nil || change.Operator != "oncall" || !strings.Contains(change.Reason, "状态写入失败") {
		t.Fatalf("emergency stop audit record = %+v", change)
	}
}

// TestEmergencyStopPartialResultReachesHTTPClient forces the task status write
// to fail and checks the HTTP control endpoint still returns the structured
// latch, cleanup inventory, and the failure reason. Returning a bare 409 here
// loses exactly the state the operator needs after a partial stop.
func TestEmergencyStopPartialResultReachesHTTPClient(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	if _, err := m.pg.UpsertTaskChannel(pgdb.TaskChannel{
		TaskID: taskID, Kind: "bridge_file", Name: "partial.php", State: "active",
		Location: "/uploads/partial.php", CleanupRequired: true, CleanupNote: "删除目标侧文件",
	}); err != nil {
		t.Fatal(err)
	}
	const functionName = "artex_test_fail_done_status_http"
	const triggerName = "artex_test_fail_done_status_http"
	if _, err := m.pg.Exec(fmt.Sprintf(`
CREATE OR REPLACE FUNCTION %s() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'simulated task status write failure';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE UPDATE ON tasks FOR EACH ROW
WHEN (NEW.id = %d AND NEW.status = 'done')
EXECUTE FUNCTION %s();`, functionName, triggerName, taskID, functionName)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec("DROP TRIGGER IF EXISTS " + triggerName + " ON tasks")
		_, _ = m.pg.Exec("DROP FUNCTION IF EXISTS " + functionName + "()")
	})

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/control",
		strings.NewReader(`{"action":"emergency_stop","operator":"oncall","reason":"部分成功回归测试"}`))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.control(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("partial emergency stop status=%d body=%s", rec.Code, rec.Body.String())
	}
	var result taskControlResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.EmergencyStopped || !strings.Contains(result.StopError, "状态写入数据库失败") {
		t.Fatalf("partial result = %+v", result)
	}
	if len(result.Cleanup) != 1 || result.Cleanup[0].Name != "partial.php" {
		t.Fatalf("cleanup inventory lost from the HTTP result: %+v", result.Cleanup)
	}
}

// TestPersistedEmergencyStopReadFailureFailsClosed makes the policy table
// unreadable and verifies that an unreadable stop record latches the task
// instead of allowing work by default.
func TestPersistedEmergencyStopReadFailureFailsClosed(t *testing.T) {
	m, _, task, taskID := newEmergencyFixture(t)
	const renamed = "task_policy_changes_ce_read_failure"
	if _, err := m.pg.Exec(`ALTER TABLE task_policy_changes RENAME TO ` + renamed); err != nil {
		t.Fatalf("hide policy table: %v", err)
	}
	defer func() {
		if _, err := m.pg.Exec(`ALTER TABLE ` + renamed + ` RENAME TO task_policy_changes`); err != nil {
			t.Fatalf("restore policy table: %v", err)
		}
	}()

	m.applyPersistedEmergencyStop(task)
	snapshot := task.lifecycleSnapshot()
	if !snapshot.EmergencyStopped {
		t.Fatal("unreadable stop record allowed the task by default")
	}
	if !strings.Contains(snapshot.EmergencyReason, "读取失败") {
		t.Fatalf("fail-closed reason = %q", snapshot.EmergencyReason)
	}
	if blocked, reason := m.emergencyStopBlock(taskID); !blocked || !strings.Contains(reason, "读取失败") {
		t.Fatalf("egress did not fail closed: blocked=%v reason=%q", blocked, reason)
	}
}

// TestEmergencyStopRefusesReAdmission verifies both the ordinary and the paused
// resume admission paths reject a latched task.
func TestEmergencyStopRefusesReAdmission(t *testing.T) {
	m, s, _, _ := newEmergencyFixture(t)
	// Create after the server restores persisted runtimes so this task has no
	// live loops yet and the assertion below observes admission alone.
	fresh, err := m.CreateTask("emergency admission", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	freshID := mustTaskID(t, fresh.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(freshID) })
	if _, err := s.emergencyStopTask(fresh, "oncall", "禁止重新准入回归测试"); err != nil {
		t.Fatalf("emergency stop: %v", err)
	}
	if _, err := s.admitTask(fresh, "resume"); err == nil || !strings.Contains(err.Error(), "紧急停止") {
		t.Fatalf("admitTask after stop: %v", err)
	}
	fresh.updateLifecycle(func(state *taskLifecycleState) { state.Paused = true })
	if _, err := s.admitPausedTask(fresh); err == nil || !strings.Contains(err.Error(), "紧急停止") {
		t.Fatalf("admitPausedTask after stop: %v", err)
	}
	if s.engine.Started(fresh.ID) {
		t.Fatal("planner/worker loops were started for an emergency-stopped task")
	}
	if persisted, err := m.pg.GetTask(freshID); err == nil && persisted != nil {
		if persisted.Status == "running" {
			t.Fatalf("persisted status was revived after stop: %+v", persisted)
		}
	}
}

// TestEmergencyStopCleanupInventoryCoversMoreThan500Channels checks the whole
// channel ledger, not just the newest page.
func TestEmergencyStopCleanupInventoryCoversMoreThan500Channels(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	if _, err := m.pg.Exec(`INSERT INTO task_channels(task_id, kind, name, state, cleanup_required, cleanup_note)
SELECT $1, 'bridge_file', 'bulk-' || g, 'active', true, '批量待清理'
FROM generate_series(1, 520) g`, taskID); err != nil {
		t.Fatal(err)
	}
	result, err := s.emergencyStopTask(task, "oncall", "超过500条清理清单回归测试")
	if err != nil {
		t.Fatalf("emergency stop: %v", err)
	}
	if len(result.Cleanup) != 520 {
		t.Fatalf("cleanup inventory has %d items, want 520", len(result.Cleanup))
	}
	seen := make(map[string]bool, len(result.Cleanup))
	for _, item := range result.Cleanup {
		seen[item.Name] = true
	}
	for _, name := range []string{"bulk-1", "bulk-260", "bulk-520"} {
		if !seen[name] {
			t.Fatalf("cleanup inventory omitted %s", name)
		}
	}
	change, err := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStop)
	if err != nil {
		t.Fatal(err)
	}
	if change == nil || len(change.After) != 520 {
		t.Fatalf("audited cleanup list has %d items, want 520", len(change.After))
	}
}

// TestEmergencyStopCancelsDespiteInventoryReadFailure verifies that the latch
// and the cancellation happen before the cleanup inventory is read, and that a
// failed page read reaches the caller as an incomplete checklist instead of a
// successful audit.
func TestEmergencyStopCancelsDespiteInventoryReadFailure(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	const renamed = "task_channels_ce_inventory_failure"
	if _, err := m.pg.Exec(`ALTER TABLE task_channels RENAME TO ` + renamed); err != nil {
		t.Fatalf("hide channel table: %v", err)
	}
	defer func() {
		if _, err := m.pg.Exec(`ALTER TABLE ` + renamed + ` RENAME TO task_channels`); err != nil {
			t.Fatalf("restore channel table: %v", err)
		}
	}()

	cancelled := make(chan bool, 1)
	s.chatMu.Lock()
	s.chatCancel[task.ID] = func(error) {
		cancelled <- task.lifecycleSnapshot().EmergencyStopped
	}
	s.chatMu.Unlock()
	defer func() {
		s.chatMu.Lock()
		delete(s.chatCancel, task.ID)
		s.chatMu.Unlock()
	}()

	result, err := s.emergencyStopTask(task, "oncall", "清理清单读取失败回归测试")
	if err == nil || !strings.Contains(err.Error(), "清理清单读取不完整") {
		t.Fatalf("incomplete inventory was not reported: %v", err)
	}
	if !result.EmergencyStopped || !result.RestartProtected || !result.CleanupIncomplete {
		t.Fatalf("stop result = %+v", result)
	}
	if !strings.Contains(result.CleanupError, "第 1 页") {
		t.Fatalf("cleanup error does not name the failed page: %q", result.CleanupError)
	}
	select {
	case latched := <-cancelled:
		if !latched {
			t.Fatal("the Agent turn was cancelled before the latch was installed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("main Agent turn was not cancelled despite the inventory failure")
	}
	if snapshot := task.lifecycleSnapshot(); !snapshot.EmergencyStopped {
		t.Fatal("latch is missing after the inventory failure")
	}
	input := []byte(`{"command":"id"}`)
	if blocked, message, err := task.Guard.Hooks().PreToolUse(context.Background(), "Bash", input); err != nil || !blocked {
		t.Fatalf("tools were not blocked: blocked=%v message=%q err=%v", blocked, message, err)
	}
	durable, err := m.pg.GetEmergencyStop(taskID)
	if err != nil || durable == nil {
		t.Fatalf("durable latch = %+v err=%v", durable, err)
	}
	change, err := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStop)
	if err != nil || change == nil {
		t.Fatalf("audit record = %+v err=%v", change, err)
	}
	if len(change.After) == 0 || !strings.Contains(strings.Join(change.After, "\n"), "清理清单读取不完整") {
		t.Fatalf("audit record claims a complete checklist: %+v", change.After)
	}
}

// TestEmergencyStopAuditFailureKeepsLatchAcrossRestart forces only the audit
// append to fail. The durable latch must survive a restart, so the stop is not
// lost just because task_policy_changes was unavailable.
func TestEmergencyStopAuditFailureKeepsLatchAcrossRestart(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	const suffix = "ce_audit_failure"
	functionName := "artex_" + suffix
	triggerName := "artex_" + suffix
	if _, err := m.pg.Exec(fmt.Sprintf(`
CREATE OR REPLACE FUNCTION %s() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'simulated policy audit failure';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE INSERT ON task_policy_changes FOR EACH ROW
WHEN (NEW.task_id = %d AND NEW.kind = '%s')
EXECUTE FUNCTION %s();`, functionName, triggerName, taskID, taskPolicyEmergencyStop, functionName)); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec("DROP TRIGGER IF EXISTS " + triggerName + " ON task_policy_changes")
		_, _ = m.pg.Exec("DROP FUNCTION IF EXISTS " + functionName + "()")
	}()

	result, err := s.emergencyStopTask(task, "oncall", "审计写入失败重启回归测试")
	if err == nil || !strings.Contains(err.Error(), "审计记录写入失败") {
		t.Fatalf("audit failure was not reported: %v", err)
	}
	if !result.EmergencyStopped || !result.RestartProtected {
		t.Fatalf("emergency result = %+v", result)
	}
	durable, derr := m.pg.GetEmergencyStop(taskID)
	if derr != nil || durable == nil {
		t.Fatalf("durable latch = %+v err=%v", durable, derr)
	}

	restarted, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("restart manager: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	restarted.LoadExisting()
	loaded, ok := restarted.Task(task.ID)
	if !ok || loaded == nil {
		t.Fatal("task was not reloaded after restart")
	}
	snapshot := loaded.lifecycleSnapshot()
	if !snapshot.EmergencyStopped || snapshot.EmergencyOperator != "oncall" ||
		!strings.Contains(snapshot.EmergencyReason, "审计写入失败") {
		t.Fatalf("restart lost the emergency latch: %+v", snapshot)
	}
}

// TestEmergencyStopPersistenceFailureIsExplicit makes the durable latch write
// fail. The stop still holds in this process, the caller is told that a restart
// is not guaranteed, and the audit fallback can re-latch after recovery.
func TestEmergencyStopPersistenceFailureIsExplicit(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	const functionName = "artex_ce_persist_failure"
	const triggerName = "artex_ce_persist_failure"
	if _, err := m.pg.Exec(fmt.Sprintf(`
CREATE OR REPLACE FUNCTION %s() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'simulated durable latch failure';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE INSERT ON task_emergency_stops
EXECUTE FUNCTION %s();`, functionName, triggerName, functionName)); err != nil {
		t.Fatal(err)
	}

	result, err := s.emergencyStopTask(task, "oncall", "持久状态写入失败回归测试")
	if err == nil || !strings.Contains(err.Error(), "重启后无法保证") {
		t.Fatalf("persistence failure was not explicit: %v", err)
	}
	if !result.EmergencyStopped || result.RestartProtected {
		t.Fatalf("emergency result = %+v", result)
	}
	if snapshot := task.lifecycleSnapshot(); !snapshot.EmergencyStopped {
		t.Fatal("in-process latch is missing after the persistence failure")
	}
	input := []byte(`{"command":"id"}`)
	if blocked, message, err := task.Guard.Hooks().PreToolUse(context.Background(), "Bash", input); err != nil || !blocked {
		t.Fatalf("tools were not blocked: blocked=%v message=%q err=%v", blocked, message, err)
	}
	if durable, derr := m.pg.GetEmergencyStop(taskID); derr != nil || durable != nil {
		t.Fatalf("durable latch should be absent: %+v err=%v", durable, derr)
	}
	if change, cerr := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStop); cerr != nil || change == nil {
		t.Fatalf("audit record = %+v err=%v", change, cerr)
	}

	// Recover the database and restart: the audit trail alone still restores the
	// latch, so the fallback fails closed rather than allowing work.
	if _, err := m.pg.Exec("DROP TRIGGER IF EXISTS " + triggerName + " ON task_emergency_stops"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec("DROP FUNCTION IF EXISTS " + functionName + "()"); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("restart manager: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	restarted.LoadExisting()
	loaded, ok := restarted.Task(task.ID)
	if !ok || loaded == nil {
		t.Fatal("task was not reloaded after restart")
	}
	if snapshot := loaded.lifecycleSnapshot(); !snapshot.EmergencyStopped {
		t.Fatal("audit fallback did not restore the latch after recovery")
	}
}

// TestPersistedEmergencyStopDurableReadFailureFailsClosed makes the durable
// latch table unreadable and verifies that the task is stopped, not allowed.
func TestPersistedEmergencyStopDurableReadFailureFailsClosed(t *testing.T) {
	m, _, task, taskID := newEmergencyFixture(t)
	const renamed = "task_emergency_stops_ce_read_failure"
	if _, err := m.pg.Exec(`ALTER TABLE task_emergency_stops RENAME TO ` + renamed); err != nil {
		t.Fatalf("hide latch table: %v", err)
	}
	defer func() {
		if _, err := m.pg.Exec(`ALTER TABLE ` + renamed + ` RENAME TO task_emergency_stops`); err != nil {
			t.Fatalf("restore latch table: %v", err)
		}
	}()

	m.applyPersistedEmergencyStop(task)
	snapshot := task.lifecycleSnapshot()
	if !snapshot.EmergencyStopped {
		t.Fatal("unreadable durable latch allowed the task by default")
	}
	if !strings.Contains(snapshot.EmergencyReason, "持久状态读取失败") {
		t.Fatalf("fail-closed reason = %q", snapshot.EmergencyReason)
	}
	if blocked, reason := m.emergencyStopBlock(taskID); !blocked {
		t.Fatalf("egress did not fail closed: %q", reason)
	}
}

// TestEmergencyStopLatchesBeforeCleanupInventoryRead blocks the channel read
// with a table lock. The latch and the Agent cancellation must already be in
// effect while that read is still waiting; otherwise a slow or failing cleanup
// inventory would delay the stop itself.
func TestEmergencyStopLatchesBeforeCleanupInventoryRead(t *testing.T) {
	m, s, task, _ := newEmergencyFixture(t)
	if _, err := m.pg.UpsertTaskChannel(pgdb.TaskChannel{
		TaskID: mustTaskID(t, task.ID), Kind: "bridge_file", Name: "held.php", State: "active",
		CleanupRequired: true,
	}); err != nil {
		t.Fatal(err)
	}
	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	locked := true
	release := func() {
		if locked {
			_ = tx.Rollback()
			locked = false
		}
	}
	defer release()
	if _, err := tx.Exec(`LOCK TABLE task_channels IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	cancelled := make(chan bool, 1)
	s.chatMu.Lock()
	s.chatCancel[task.ID] = func(error) {
		cancelled <- task.lifecycleSnapshot().EmergencyStopped
	}
	s.chatMu.Unlock()
	defer func() {
		s.chatMu.Lock()
		delete(s.chatCancel, task.ID)
		s.chatMu.Unlock()
	}()

	done := make(chan error, 1)
	go func() {
		_, stopErr := s.emergencyStopTask(task, "oncall", "清理清单读取阻塞回归测试")
		done <- stopErr
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !task.lifecycleSnapshot().EmergencyStopped {
		if time.Now().After(deadline) {
			release()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
			t.Fatal("latch waited for the blocked cleanup inventory")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case latched := <-cancelled:
		if !latched {
			release()
			t.Fatal("Agent cancellation ran before the latch was installed")
		}
	case <-time.After(3 * time.Second):
		release()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		t.Fatal("Agent turn was not cancelled while the cleanup inventory was blocked")
	}
	release()
	select {
	case stopErr := <-done:
		if stopErr != nil {
			t.Fatalf("emergency stop after release: %v", stopErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("emergency stop did not finish after the inventory lock was released")
	}
}

// TestEmergencyStopClosesPivotsBeforeBlockedInventoryRead keeps the channel
// table locked and verifies that a live pivot listener is closed while the stop
// is still waiting for the inventory read, and that the closed session still
// appears in the cleanup checklist.
func TestEmergencyStopClosesPivotsBeforeBlockedInventoryRead(t *testing.T) {
	m, s, task, _ := newEmergencyFixture(t)
	session := openLifecycleFixture(t, task.PivotManager(), "stop-pivot")
	parsed, err := url.Parse(session.ExternalProxyURL())
	if err != nil {
		t.Fatalf("parse pivot url: %v", err)
	}
	proxyAddr := parsed.Host
	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("pivot listener was not open before the stop: %v", err)
	}
	_ = conn.Close()

	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	locked := true
	release := func() {
		if locked {
			_ = tx.Rollback()
			locked = false
		}
	}
	defer release()
	if _, err := tx.Exec(`LOCK TABLE task_channels IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct {
		result taskControlResult
		err    error
	}, 1)
	go func() {
		result, stopErr := s.emergencyStopTask(task, "oncall", "资源关闭先于清理清单回归测试")
		done <- struct {
			result taskControlResult
			err    error
		}{result: result, err: stopErr}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !task.lifecycleSnapshot().EmergencyStopped {
		if time.Now().After(deadline) {
			release()
			<-done
			t.Fatal("latch waited for the blocked cleanup inventory")
		}
		time.Sleep(10 * time.Millisecond)
	}

	closeDeadline := time.Now().Add(3 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
		}
		if dialErr != nil && len(task.PivotManager().List()) == 0 {
			break
		}
		if time.Now().After(closeDeadline) {
			release()
			<-done
			t.Fatalf("pivot stayed open while the cleanup inventory was blocked: dial_err=%v sessions=%d",
				dialErr, len(task.PivotManager().List()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case outcome := <-done:
		release()
		t.Fatalf("stop finished while the cleanup inventory was blocked: %v", outcome.err)
	default:
	}
	release()
	var outcome struct {
		result taskControlResult
		err    error
	}
	select {
	case outcome = <-done:
		if outcome.err != nil {
			t.Fatalf("emergency stop after release: %v", outcome.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("emergency stop did not finish after the inventory lock was released")
	}
	found := false
	for _, item := range outcome.result.Cleanup {
		if item.Kind == "pivot" && item.Name == "stop-pivot" {
			found = true
			if item.State != "local_closed" {
				t.Fatalf("closed pivot cleanup state = %q", item.State)
			}
		}
	}
	if !found {
		t.Fatalf("cleanup checklist lost the closed pivot: %+v", outcome.result.Cleanup)
	}
}

// TestClearEmergencyStopFailureKeepsStopAcrossRestart forces the durable latch
// write to fail (so only the audit record exists), then makes the transactional
// delete fail. Nothing may commit: no clear audit row, the in-memory latch stays,
// and a restart must still restore the stop from the audit trail.
func TestClearEmergencyStopFailureKeepsStopAcrossRestart(t *testing.T) {
	m, s, task, taskID := newEmergencyFixture(t)
	const functionName = "artex_ce_clear_failure"
	const triggerName = "artex_ce_clear_failure"
	if _, err := m.pg.Exec(fmt.Sprintf(`
CREATE OR REPLACE FUNCTION %s() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'simulated durable latch write failure';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER %s BEFORE INSERT ON task_emergency_stops
EXECUTE FUNCTION %s();`, functionName, triggerName, functionName)); err != nil {
		t.Fatal(err)
	}
	result, err := s.emergencyStopTask(task, "oncall", "清除失败重启回归测试")
	if err == nil || !strings.Contains(err.Error(), "重启后无法保证") {
		t.Fatalf("persistence failure was not reported: %v", err)
	}
	if !result.EmergencyStopped || result.RestartProtected {
		t.Fatalf("emergency result = %+v", result)
	}
	if _, err := m.pg.Exec("DROP TRIGGER IF EXISTS " + triggerName + " ON task_emergency_stops"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec("DROP FUNCTION IF EXISTS " + functionName + "()"); err != nil {
		t.Fatal(err)
	}
	if durable, derr := m.pg.GetEmergencyStop(taskID); derr != nil || durable != nil {
		t.Fatalf("durable latch should be absent before the clear: %+v err=%v", durable, derr)
	}

	const renamed = "task_emergency_stops_ce_clear_failure"
	if _, err := m.pg.Exec(`ALTER TABLE task_emergency_stops RENAME TO ` + renamed); err != nil {
		t.Fatal(err)
	}
	restored := false
	defer func() {
		if !restored {
			_, _ = m.pg.Exec(`ALTER TABLE ` + renamed + ` RENAME TO task_emergency_stops`)
		}
	}()

	if _, err := s.clearEmergencyStop(task, "oncall", "复核后清除"); err == nil ||
		!strings.Contains(err.Error(), "未提交") {
		t.Fatalf("clear failure was not reported: %v", err)
	}
	if !task.lifecycleSnapshot().EmergencyStopped {
		t.Fatal("failed clear dropped the in-memory latch")
	}
	cleared, err := m.pg.LatestTaskPolicyChange(taskID, taskPolicyEmergencyStopCleared)
	if err != nil {
		t.Fatal(err)
	}
	if cleared != nil {
		t.Fatalf("failed clear committed an audit record: %+v", cleared)
	}
	if _, err := m.pg.Exec(`ALTER TABLE ` + renamed + ` RENAME TO task_emergency_stops`); err != nil {
		t.Fatalf("restore latch table: %v", err)
	}
	restored = true

	restarted, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("restart manager: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	restarted.LoadExisting()
	loaded, ok := restarted.Task(task.ID)
	if !ok || loaded == nil {
		t.Fatal("task was not reloaded after restart")
	}
	snapshot := loaded.lifecycleSnapshot()
	if !snapshot.EmergencyStopped || snapshot.EmergencyOperator != "oncall" {
		t.Fatalf("restart allowed a task whose clear failed: %+v", snapshot)
	}
}

func TestEmergencyStopCancelsTaskScopedConversations(t *testing.T) {
	_, s, task, taskID := newEmergencyFixture(t)
	conv, err := s.m.pg.CreateConversation("mainagent", "task-scoped emergency stop", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetConversationTaskScope(conv.ID, &taskID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteConversation(conv.ID) })

	key := s.convBusyKey(conv.ID)
	cancelled := make(chan string, 1)
	s.chatMu.Lock()
	s.chatCancel[key] = func(cause error) {
		if abort, ok := cause.(*agent.AbortCause); ok {
			cancelled <- abort.Code
			return
		}
		cancelled <- "other"
	}
	s.chatMu.Unlock()
	t.Cleanup(func() {
		s.chatMu.Lock()
		delete(s.chatCancel, key)
		s.chatMu.Unlock()
	})

	if _, err := s.emergencyStopTask(task, "oncall", "取消任务会话回归测试"); err != nil {
		t.Fatalf("emergency stop failed: %v", err)
	}
	select {
	case code := <-cancelled:
		if code != agent.AbortChatEmergencyStop.Code {
			t.Fatalf("conversation cancel cause = %q, want %q", code, agent.AbortChatEmergencyStop.Code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("task-scoped conversation was not cancelled")
	}
}
