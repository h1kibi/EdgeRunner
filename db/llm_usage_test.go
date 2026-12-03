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
   AND column_name IN ('queue_ms','ttft_ms','max_idle_ms','error_code')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 4 {
		t.Fatalf("timing columns present=%d want 4", columns)
	}

	taskID := fmt.Sprintf("llm-usage-timing-%d", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID: taskID, Worker: "worker", Model: "test-model", ProfileName: "test",
		LatencyMs: 900, QueueMs: 80, TTFTMs: 123, MaxIdleMs: 456, ErrorCode: "timeout",
		InputTokens: 7, OutputTokens: 3, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	var latency, queueMs, ttft, idle int
	var errorCode string
	if err := d.QueryRow(`SELECT latency_ms, queue_ms, ttft_ms, max_idle_ms, COALESCE(error_code,'') FROM llm_usage WHERE task_id=$1`, taskID).
		Scan(&latency, &queueMs, &ttft, &idle, &errorCode); err != nil {
		t.Fatal(err)
	}
	if latency != 900 || queueMs != 80 || ttft != 123 || idle != 456 || errorCode != "timeout" {
		t.Fatalf("latency=%d queue=%d ttft=%d idle=%d error_code=%q", latency, queueMs, ttft, idle, errorCode)
	}
}
