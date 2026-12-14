package server

import (
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestBusinessHealthPauseCachesOnlyBlocks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.pg.CreateTaskWithOptions("health pause", "review anomalies", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(task.ID) }()

	target := "https://shop.example/health"
	if _, err := m.pg.RecordBusinessHealthBaseline(task.ID, target, "checkout",
		map[string]any{"status": 200}, 40, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.RecordBusinessHealthCheck(task.ID, target, "checkout",
		map[string]any{"status": 200}, map[string]any{"status": 503},
		pgdb.BusinessHealthAnomaly, "状态码变化，需要复核", 900, nil); err != nil {
		t.Fatal(err)
	}
	blocked, reason := m.businessHealthPause(task.ID)
	if !blocked || !strings.Contains(reason, "1 个业务健康信号待复核") {
		t.Fatalf("anomaly gate = %v %q", blocked, reason)
	}

	// A review recorded inside the cache window does not override the cached
	// block. Holding a block is safe; the next refresh applies the review.
	if _, err := m.pg.RecordBusinessHealthCheck(task.ID, target, "checkout",
		map[string]any{"status": 200}, map[string]any{"status": 200},
		pgdb.BusinessHealthNormal, "复查恢复正常", 50, nil); err != nil {
		t.Fatal(err)
	}
	if blocked, _ := m.businessHealthPause(task.ID); !blocked {
		t.Fatal("cached block was not reused")
	}
	m.healthMu.Lock()
	entry := m.healthCache[task.ID]
	entry.expires = time.Now().Add(-time.Second)
	m.healthCache[task.ID] = entry
	m.healthMu.Unlock()
	blocked, reason = m.businessHealthPause(task.ID)
	if blocked || reason != "" {
		t.Fatalf("resolved anomaly still paused: %v %q", blocked, reason)
	}
	if _, ok := m.healthCache[task.ID]; ok {
		t.Fatal("an allow answer was cached and could hide a later anomaly")
	}

	// A new anomaly after an allow read must block on the very next call rather
	// than waiting for a cache TTL.
	if _, err := m.pg.RecordBusinessHealthCheck(task.ID, target, "checkout",
		map[string]any{"status": 200}, map[string]any{"status": 503},
		pgdb.BusinessHealthAnomaly, "复查后再次异常", 700, nil); err != nil {
		t.Fatal(err)
	}
	blocked, reason = m.businessHealthPause(task.ID)
	if !blocked || !strings.Contains(reason, "待复核") {
		t.Fatalf("new anomaly was hidden by an allow cache: %v %q", blocked, reason)
	}
}

func TestBusinessHealthPauseFailsClosedWhenLedgerUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.pg.CreateTaskWithOptions("health read failure", "fail closed", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	blocked, reason := m.businessHealthPause(task.ID)
	if !blocked || !strings.Contains(reason, "读取失败") {
		t.Fatalf("unreadable ledger did not pause high-impact actions: %v %q", blocked, reason)
	}
}
