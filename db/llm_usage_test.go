package db

import (
	"fmt"
	"testing"
	"time"
)

func TestLLMUsageTimingColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	// Idempotent migration path for an existing table.
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("second ensure: %v", err)
	}

	var columns int
	if err := d.QueryRow(`
SELECT count(*) FROM information_schema.columns
 WHERE table_schema = current_schema() AND table_name='llm_usage'
   AND column_name IN ('ttft_ms','max_idle_ms')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 2 {
		t.Fatalf("timing columns present=%d want 2", columns)
	}

	taskID := fmt.Sprintf("llm-usage-timing-%d", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID: taskID, Worker: "worker", Model: "test-model", ProfileName: "test",
		LatencyMs: 900, TTFTMs: 123, MaxIdleMs: 456,
		InputTokens: 7, OutputTokens: 3, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	var latency, ttft, idle int
	if err := d.QueryRow(`SELECT latency_ms, ttft_ms, max_idle_ms FROM llm_usage WHERE task_id=$1`, taskID).
		Scan(&latency, &ttft, &idle); err != nil {
		t.Fatal(err)
	}
	if latency != 900 || ttft != 123 || idle != 456 {
		t.Fatalf("latency=%d ttft=%d idle=%d", latency, ttft, idle)
	}
}
