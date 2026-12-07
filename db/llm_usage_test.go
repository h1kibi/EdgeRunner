package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestLLMUsageFirstEventPersistence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	taskID := fmt.Sprintf("llm-usage-timing-%d", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	gatewayQueue, firstEvent, firstContent := 64, 80, 123
	if err := d.InsertLLMUsage(&LLMUsage{
		TaskID: taskID, Worker: "worker", Model: "test-model", ProfileName: "test",
		LatencyMs: 900, GatewayQueueMs: &gatewayQueue, FirstEventMs: &firstEvent, FirstContentMs: &firstContent, MaxIdleMs: 456, ErrorCode: "timeout",
		InputTokens: 7, OutputTokens: 3, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	var latency, gateway, first, content, idle int
	var errorCode string
	if err := d.QueryRow(`SELECT latency_ms, gateway_queue_ms, first_event_ms, first_content_ms, max_idle_ms, error_code FROM llm_usage WHERE task_id=$1`, taskID).
		Scan(&latency, &gateway, &first, &content, &idle, &errorCode); err != nil {
		t.Fatal(err)
	}
	if latency != 900 || gateway != 64 || first != 80 || content != 123 || idle != 456 || errorCode != "timeout" {
		t.Fatalf("latency=%d gateway=%d first_event=%d first_content=%d idle=%d error_code=%q", latency, gateway, first, content, idle, errorCode)
	}
}

func TestLLMUsageMigratesLegacyTiming(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TEMP TABLE llm_usage (
    id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ DEFAULT now(), task_id TEXT, exploration_id BIGINT,
    worker TEXT, model TEXT, profile_name TEXT, latency_ms INTEGER, queue_ms INTEGER NOT NULL DEFAULT 0, ttft_ms INTEGER,
    input_tokens INTEGER, output_tokens INTEGER, cache_read INTEGER, cache_write INTEGER, status TEXT
);
INSERT INTO llm_usage(task_id,queue_ms,latency_ms,ttft_ms)
VALUES ('legacy-positive',80,150,110),('legacy-ambiguous',0,90,90);`); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	zero := 0
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: "measured-zero", GatewayQueueMs: &zero, FirstEventMs: &zero, FirstContentMs: &zero}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: "absent"}); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		task                    string
		gateway, first, content sql.NullInt64
	}{
		{"legacy-positive", sql.NullInt64{}, sql.NullInt64{Int64: 80, Valid: true}, sql.NullInt64{Int64: 110, Valid: true}},
		{"legacy-ambiguous", sql.NullInt64{}, sql.NullInt64{}, sql.NullInt64{}},
		{"measured-zero", sql.NullInt64{Valid: true}, sql.NullInt64{Valid: true}, sql.NullInt64{Valid: true}},
		{"absent", sql.NullInt64{}, sql.NullInt64{}, sql.NullInt64{}},
	} {
		var gateway, first, content sql.NullInt64
		if err := d.QueryRow(`SELECT gateway_queue_ms, first_event_ms, first_content_ms FROM llm_usage WHERE task_id=$1`, tc.task).Scan(&gateway, &first, &content); err != nil {
			t.Fatal(err)
		}
		if gateway != tc.gateway || first != tc.first || content != tc.content {
			t.Fatalf("%s gateway=%+v first_event=%+v first_content=%+v, want %+v, %+v and %+v", tc.task, gateway, first, content, tc.gateway, tc.first, tc.content)
		}
	}
}

func TestRestoreArchiveUsageTimingMapping(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(`CREATE TEMP TABLE llm_usage (id BIGINT PRIMARY KEY, gateway_queue_ms INTEGER, first_event_ms INTEGER, first_content_ms INTEGER, error_code TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows := json.RawMessage(`[
 {"id":1,"gateway_queue_ms":60,"queue_ms":80,"latency_ms":150,"ttft_ms":110},
 {"id":2,"queue_ms":0,"latency_ms":90,"ttft_ms":90},
 {"id":3,"queue_ms":null,"ttft_ms":45,"latency_ms":null},
 {"id":4},
 {"id":5,"queue_ms":80,"first_event_ms":0,"latency_ms":90,"ttft_ms":85,"first_content_ms":0},
 {"id":6,"queue_ms":80,"first_event_ms":null,"latency_ms":90,"ttft_ms":85,"first_content_ms":null}
]`)
	if err := insertArchiveRows(tx, "llm_usage", rows); err != nil {
		t.Fatal(err)
	}
	for i, want := range [...]struct {
		gateway, first, content sql.NullInt64
	}{
		{sql.NullInt64{Int64: 60, Valid: true}, sql.NullInt64{Int64: 80, Valid: true}, sql.NullInt64{Int64: 110, Valid: true}},
		{sql.NullInt64{}, sql.NullInt64{}, sql.NullInt64{}},
		{sql.NullInt64{}, sql.NullInt64{}, sql.NullInt64{}},
		{sql.NullInt64{}, sql.NullInt64{}, sql.NullInt64{}},
		{sql.NullInt64{}, sql.NullInt64{Valid: true}, sql.NullInt64{Valid: true}},
		{sql.NullInt64{}, sql.NullInt64{}, sql.NullInt64{}},
	} {
		var gateway, first, content sql.NullInt64
		if err := tx.QueryRow(`SELECT gateway_queue_ms, first_event_ms, first_content_ms FROM llm_usage WHERE id=$1`, i+1).Scan(&gateway, &first, &content); err != nil {
			t.Fatal(err)
		}
		if gateway != want.gateway || first != want.first || content != want.content {
			t.Fatalf("row %d gateway=%+v first_event=%+v first_content=%+v, want %+v, %+v and %+v", i+1, gateway, first, content, want.gateway, want.first, want.content)
		}
	}
}
