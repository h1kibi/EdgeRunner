package server

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func checkpointHealthTask(t *testing.T) (*Manager, *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("checkpoint health", "long chain handoff", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return m, task
}

func addHealthIntent(t *testing.T, store *db.ExplorationStore, routeID int64, summary string) int64 {
	t.Helper()
	id, _, err := store.AddIntentWithEdges(map[string]any{
		"summary": summary, "objective": "verify the long chain",
		"path_phase": "validation",
	}, 5, nil, "planner", routeID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func writeHealthCheckpoint(t *testing.T, e *Engine, task *Task, intentID int64, runID string, start int64) db.FactPayload {
	t.Helper()
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("intent node: %+v err=%v", node, err)
	}
	cpID, err := e.writeRunCheckpoint(task, node, runID, time.Now().Add(-time.Second), start, "completed")
	if err != nil {
		t.Fatal(err)
	}
	cp, err := task.Store.GetNode(cpID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint node: %+v err=%v", cp, err)
	}
	return db.ParseFactPayload(cp.Payload)
}

func TestRunCheckpointUnproductiveStreakAndReset(t *testing.T) {
	m, task := checkpointHealthTask(t)
	store := task.Store
	intentID := addHealthIntent(t, store, 0, "unproductive route")
	e := NewEngine(m)
	start, _ := store.ActivityMaxID()

	p := writeHealthCheckpoint(t, e, task, intentID, "run-1", start)
	if p.ConsecutiveUnproductiveRuns != 1 || p.RunProductive {
		t.Fatalf("first checkpoint health=%+v", p)
	}
	p = writeHealthCheckpoint(t, e, task, intentID, "run-2", start)
	if p.ConsecutiveUnproductiveRuns != 2 || p.RunProductive || p.LastProductiveAt != "" {
		t.Fatalf("second checkpoint health=%+v", p)
	}

	if _, err := store.AddNodeLinked(db.KindFinding, map[string]any{
		"summary": "confirmed SQL injection", "severity": "high",
	}, 0, "confirmed", "worker", nil, intentID, db.RelYields); err != nil {
		t.Fatal(err)
	}
	p = writeHealthCheckpoint(t, e, task, intentID, "run-3", start)
	if p.ConsecutiveUnproductiveRuns != 0 || !p.RunProductive {
		t.Fatalf("finding did not reset streak: %+v", p)
	}
	if _, err := time.Parse(time.RFC3339, p.LastProductiveAt); err != nil {
		t.Fatalf("last_productive_at=%q: %v", p.LastProductiveAt, err)
	}
}

func TestRunCheckpointHighValueProgressEventResetsStreak(t *testing.T) {
	m, task := checkpointHealthTask(t)
	store := task.Store
	intentID := addHealthIntent(t, store, 0, "progress event route")
	e := NewEngine(m)
	start, _ := store.ActivityMaxID()

	if p := writeHealthCheckpoint(t, e, task, intentID, "run-1", start); p.ConsecutiveUnproductiveRuns != 1 {
		t.Fatalf("first checkpoint health=%+v", p)
	}
	if _, err := store.AddNodeLinked(db.KindFact, map[string]any{
		"fact_type": db.FactTypeClaim, "summary": "weakness validated",
		"progress_event": "validated_weakness",
	}, 0, "confirmed", "worker", nil, intentID, db.RelYields); err != nil {
		t.Fatal(err)
	}
	p := writeHealthCheckpoint(t, e, task, intentID, "run-2", start)
	if p.ConsecutiveUnproductiveRuns != 0 || !p.RunProductive || p.LastProductiveAt == "" {
		t.Fatalf("high-value progress did not reset streak: %+v", p)
	}
}

func TestRunCheckpointChannelFailureIsRecordedSeparately(t *testing.T) {
	m, task := checkpointHealthTask(t)
	store := task.Store
	intentID := addHealthIntent(t, store, 0, "channel failure route")
	e := NewEngine(m)
	start, _ := store.ActivityMaxID()

	if p := writeHealthCheckpoint(t, e, task, intentID, "run-1", start); p.ConsecutiveUnproductiveRuns != 1 {
		t.Fatalf("first checkpoint health=%+v", p)
	}
	if _, err := store.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "work#1", Kind: "tool_result", Tool: "http_request",
		Summary: "通道故障：上游代理连接被重置",
	}); err != nil {
		t.Fatal(err)
	}
	p := writeHealthCheckpoint(t, e, task, intentID, "run-2", start)
	if p.ConsecutiveUnproductiveRuns != 1 {
		t.Fatalf("channel failure counted as unproductive: %+v", p)
	}
	if p.ChannelFailureCount != 1 || !strings.Contains(p.LastChannelFailure, "通道故障") || p.RunProductive {
		t.Fatalf("channel failure not recorded: %+v", p)
	}
	if !strings.Contains(p.HandoffNote, "通道故障") {
		t.Fatalf("handoff note missing channel failure: %q", p.HandoffNote)
	}
}

func TestRunCheckpointRetryDoesNotDoubleCount(t *testing.T) {
	m, task := checkpointHealthTask(t)
	store := task.Store
	intentID := addHealthIntent(t, store, 0, "retry route")
	e := NewEngine(m)
	start, _ := store.ActivityMaxID()

	first := writeHealthCheckpoint(t, e, task, intentID, "run-retry", start)
	second := writeHealthCheckpoint(t, e, task, intentID, "run-retry", start)
	if first.ConsecutiveUnproductiveRuns != 1 || second.ConsecutiveUnproductiveRuns != 1 {
		t.Fatalf("retry double counted: first=%+v second=%+v", first, second)
	}
	if second.CreatedByRun != "run-retry" {
		t.Fatalf("retry checkpoint run=%q", second.CreatedByRun)
	}
}

func TestRunCheckpointLegacyPayloadReadsZero(t *testing.T) {
	m, task := checkpointHealthTask(t)
	store := task.Store
	intentID := addHealthIntent(t, store, 0, "legacy route")
	e := NewEngine(m)

	legacy := map[string]any{
		"fact_type": db.FactTypeCheckpoint, "summary": "legacy checkpoint",
		"route_id": intentID, "intent_id": intentID,
		"created_by_run": "legacy-run", "run_id": "legacy-run",
	}
	cpID, err := store.AddNodeLinked(db.KindFact, legacy, 0, "confirmed", "system", nil, intentID, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := store.GetNode(cpID)
	if err != nil || cp == nil {
		t.Fatalf("legacy checkpoint: %+v err=%v", cp, err)
	}
	p := db.ParseFactPayload(cp.Payload)
	if p.ConsecutiveUnproductiveRuns != 0 || p.LastProductiveAt != "" || p.AutoContinuationCount != 0 {
		t.Fatalf("legacy checkpoint read non-zero health: %+v", p)
	}

	start, _ := store.ActivityMaxID()
	next := writeHealthCheckpoint(t, e, task, intentID, "run-after-legacy", start)
	if next.ConsecutiveUnproductiveRuns != 1 {
		t.Fatalf("legacy checkpoint should count as zero: %+v", next)
	}
	// Deleting a task with a legacy checkpoint must not fail on missing fields.
	if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestRunCheckpointAutoContinuationCountByRoute(t *testing.T) {
	m, task := checkpointHealthTask(t)
	store := task.Store
	intentID := addHealthIntent(t, store, 0, "followup route")
	e := NewEngine(m)
	start, _ := store.ActivityMaxID()

	if p := writeHealthCheckpoint(t, e, task, intentID, "run-before-followup", start); p.AutoContinuationCount != 0 {
		t.Fatalf("empty followup table count=%d want 0", p.AutoContinuationCount)
	}

	findingNode, err := store.AddNodeLinked(db.KindFinding, map[string]any{
		"summary": "confirmed SSRF", "severity": "high",
	}, 0, "confirmed", "worker", nil, intentID, db.RelYields)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	findingID, err := m.pg.AddFinding(taskID, findingNode, "ssrf", "SSRF", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		kind  string
		state string
	}{
		{"impact-proof", db.FindingFollowupQueued},
		{"lateral", db.FindingFollowupDone},
		{"deferred-kind", db.FindingFollowupDeferred},
	} {
		if _, inserted, err := store.CreateFindingFollowup(db.FindingFollowup{
			TaskID: taskID, FindingID: findingID, RouteID: intentID,
			Kind: f.kind, State: f.state,
		}); err != nil || !inserted {
			t.Fatalf("create followup %s: inserted=%v err=%v", f.kind, inserted, err)
		}
	}

	counts, err := store.AutoContinuationCounts([]int64{intentID, intentID + 1000})
	if err != nil {
		t.Fatal(err)
	}
	if counts[intentID] != 2 {
		t.Fatalf("auto continuation count=%d want 2", counts[intentID])
	}
	if counts[intentID+1000] != 0 {
		t.Fatalf("empty route count=%d want 0", counts[intentID+1000])
	}

	p := writeHealthCheckpoint(t, e, task, intentID, "run-followup", start)
	if p.AutoContinuationCount != 2 {
		t.Fatalf("checkpoint auto_continuation_count=%d want 2", p.AutoContinuationCount)
	}
}
