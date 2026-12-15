package db

import (
	"context"
	"testing"
)

func TestTaskCyberspaceUsageRecordsSuccessAndFailure(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("cyberspace usage", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	if err := d.RecordTaskCyberspaceQuery(context.Background(), TaskCyberspaceQuery{
		TaskID: task.ID, Provider: "fofa", Query: "domain=example.test", Page: 1, PageSize: 20,
		Status: "success", ResultCount: 7, DurationMS: 123,
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordTaskCyberspaceQuery(context.Background(), TaskCyberspaceQuery{
		TaskID: task.ID, Provider: "shodan", Query: "domain=example.test", Page: 1, PageSize: 20,
		Status: "timeout", DurationMS: 20000, Error: "provider timed out",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordTaskCyberspaceQuery(context.Background(), TaskCyberspaceQuery{
		TaskID: task.ID, Provider: "hunter", Query: "domain=example.test", Page: 1, PageSize: 20,
		Status: "quota_exhausted", Error: "CyberMap 额度已耗尽（quota_exhausted）",
	}); err != nil {
		t.Fatal(err)
	}
	usage, err := d.TaskCyberspaceUsage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.Queries != 3 || usage.Success != 1 || usage.Timeouts != 1 || usage.Errors != 0 || usage.QuotaExhausted != 1 || usage.Results != 7 {
		t.Fatalf("usage = %+v", usage)
	}
	if usage.LastStatus != "quota_exhausted" || usage.LastResultNum != 0 {
		t.Fatalf("last usage = %+v", usage)
	}
	rows, err := d.ListTaskCyberspaceQueries(task.ID, 10)
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
}
