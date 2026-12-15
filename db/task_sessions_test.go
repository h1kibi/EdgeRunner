package db

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTaskSessionsLifecycleIsolationAndAudit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task1 := newEngagementTestTask(t, d, TaskCreateOptions{})
	task2 := newEngagementTestTask(t, d, TaskCreateOptions{})
	var credentialID int64
	if err := d.QueryRow(`INSERT INTO task_credentials(task_id, role, kind, secret_cipher)
VALUES($1,'user','password',$2) RETURNING id`, task1.ID, []byte{1, 2, 3}).Scan(&credentialID); err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	past := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)

	session, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task1.ID, Name: "admin", Role: "admin", Tenant: "acme",
		CredentialID: &credentialID, ExpiresAt: &future,
	}, true, "alice", "人工登录注入")
	if err != nil {
		t.Fatal(err)
	}
	if session.ID <= 0 || session.CookieFile != "cookies/admin.cookies" || session.State != TaskSessionStateActive {
		t.Fatalf("created session = %+v", session)
	}
	if session.Operator != "alice" || session.Reason != "人工登录注入" {
		t.Fatalf("operator/reason = %q/%q", session.Operator, session.Reason)
	}

	// Invalid names and cross-task credentials are rejected.
	for _, name := range []string{"", "none", "NONE", "../x", "a/b", "a b", strings.Repeat("a", 65)} {
		if _, err := d.UpsertTaskSessionWithAudit(TaskSession{TaskID: task1.ID, Name: name}, true, "alice", "bad"); !errors.Is(err, ErrTaskSessionInvalid) {
			t.Fatalf("name %q: err=%v, want ErrTaskSessionInvalid", name, err)
		}
	}
	var otherCredentialID int64
	if err := d.QueryRow(`INSERT INTO task_credentials(task_id, role, kind, secret_cipher)
VALUES($1,'user','password',$2) RETURNING id`, task2.ID, []byte{4}).Scan(&otherCredentialID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task1.ID, Name: "admin", CredentialID: &otherCredentialID,
	}, true, "alice", "cross task credential"); !errors.Is(err, ErrTaskSessionInvalid) {
		t.Fatalf("cross-task credential err=%v, want ErrTaskSessionInvalid", err)
	}

	// Same name in another task is isolated; names are unique per task.
	other, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task2.ID, Name: "admin", Role: "ordinary", Tenant: "beta",
	}, true, "bob", "独立任务会话")
	if err != nil || other.TaskID != task2.ID || other.CookieFile != "cookies/admin.cookies" {
		t.Fatalf("task2 session = %+v err=%v", other, err)
	}
	list1, err := d.ListTaskSessions(task1.ID)
	if err != nil || len(list1) != 1 || list1[0].TaskID != task1.ID || list1[0].Role != "admin" {
		t.Fatalf("task1 sessions = %+v err=%v", list1, err)
	}
	list2, err := d.ListTaskSessions(task2.ID)
	if err != nil || len(list2) != 1 || list2[0].Role != "ordinary" {
		t.Fatalf("task2 sessions = %+v err=%v", list2, err)
	}
	if _, err := d.GetTaskSession(task2.ID, "missing"); !errors.Is(err, ErrTaskSessionNotFound) {
		t.Fatalf("missing session err=%v, want not found", err)
	}
	if _, err := d.GetTaskSession(task2.ID, "../x"); !errors.Is(err, ErrTaskSessionInvalid) {
		t.Fatalf("invalid get name err=%v, want invalid", err)
	}

	// Metadata-only update keeps cookie_file and preserves active state.
	updated, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task1.ID, Name: "admin", Role: "ordinary", Tenant: "acme-2",
		CredentialID: &credentialID, ExpiresAt: &future,
	}, false, "alice", "调整角色")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Role != "ordinary" || updated.Tenant != "acme-2" || updated.CookieFile != "cookies/admin.cookies" {
		t.Fatalf("updated session = %+v", updated)
	}

	// Expiry is derived on read, never stored as active-looking.
	expired, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task1.ID, Name: "expired", ExpiresAt: &past,
	}, true, "alice", "已过期会话")
	if err != nil || expired.State != TaskSessionStateExpired {
		t.Fatalf("expired session = %+v err=%v", expired, err)
	}
	loadedExpired, err := d.GetTaskSession(task1.ID, "expired")
	if err != nil || loadedExpired.State != TaskSessionStateExpired {
		t.Fatalf("reloaded expired = %+v err=%v", loadedExpired, err)
	}

	// Invalidate dominates expiry, and metadata-only upsert does not reactivate.
	invalidated, err := d.InvalidateTaskSession(task1.ID, "admin", "bob", "检测到退出登录")
	if err != nil || invalidated.State != TaskSessionStateInvalidated || invalidated.Operator != "bob" {
		t.Fatalf("invalidated = %+v err=%v", invalidated, err)
	}
	kept, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task1.ID, Name: "admin", Role: "ordinary", Tenant: "acme-2",
		CredentialID: &credentialID, ExpiresAt: &future,
	}, false, "bob", "仅更新元数据")
	if err != nil || kept.State != TaskSessionStateInvalidated {
		t.Fatalf("metadata update reactivated session: %+v err=%v", kept, err)
	}
	reactivated, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task1.ID, Name: "admin", Role: "admin", Tenant: "acme",
		CredentialID: &credentialID, ExpiresAt: &future,
	}, true, "alice", "重新注入 Cookie")
	if err != nil || reactivated.State != TaskSessionStateActive {
		t.Fatalf("reactivated = %+v err=%v", reactivated, err)
	}

	// Audit trail is task-scoped, Chinese, and never contains cookie material.
	changes, err := d.ListTaskPolicyChanges(task1.ID, 20)
	if err != nil || len(changes) == 0 {
		t.Fatalf("policy changes = %+v err=%v", changes, err)
	}
	sawInventory, sawInvalidate := false, false
	for _, change := range changes {
		switch change.Kind {
		case "session_inventory":
			sawInventory = true
		case "session_invalidate":
			sawInvalidate = true
		}
		joined := strings.Join(change.Before, "\n") + strings.Join(change.After, "\n")
		if !strings.Contains(joined, "会话 ") {
			t.Fatalf("audit summary not Chinese session line: %+v", change)
		}
	}
	if !sawInventory || !sawInvalidate {
		t.Fatalf("missing session audit kinds: %+v", changes)
	}

	deleted, err := d.DeleteTaskSession(task1.ID, "expired")
	if err != nil || !deleted {
		t.Fatalf("delete session = %v err=%v", deleted, err)
	}
	deleted, err = d.DeleteTaskSession(task1.ID, "expired")
	if err != nil || deleted {
		t.Fatalf("second delete = %v err=%v", deleted, err)
	}
	if _, err := d.GetTaskSession(task1.ID, "expired"); !errors.Is(err, ErrTaskSessionNotFound) {
		t.Fatalf("deleted session still present: %v", err)
	}
}

func TestTaskSessionsOldArchiveMissingTable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "task_sessions", nil); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	sessions, err := d.ListTaskSessions(task.ID)
	if err != nil || len(sessions) != 0 {
		t.Fatalf("missing archive table should restore no sessions: %+v err=%v", sessions, err)
	}
}
