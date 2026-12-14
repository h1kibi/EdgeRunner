package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func c3TriageServer(t *testing.T) (*Server, *db.DB, string, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("c3 triage followup", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Assets().DeleteByTaskID(taskID)
		_ = m.pg.DeleteTask(taskID)
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { stopAllServerTasks(s, m) })
	return s, m.pg, task.ID, taskID
}

func c3ConfirmFinding(t *testing.T, s *Server, recorded *db.RecordedFinding) {
	t.Helper()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"triage_state": "confirmed"})
	req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/"+strconv.FormatInt(recorded.FindingID, 10), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// The bare triage ToolSet previously skipped the open-intent cap. Confirmation
// must defer the followup instead of exceeding the planner's frontier bound.
func TestC3TriageFollowupRespectsOpenIntentCap(t *testing.T) {
	s, pg, _, taskID := c3TriageServer(t)
	dbTask, err := pg.GetTask(taskID)
	if err != nil || dbTask == nil {
		t.Fatalf("task row: %+v err=%v", dbTask, err)
	}
	store := pg.Exploration(dbTask.ExplorationID)
	openCap := 2 * s.m.Workers()
	for i := range openCap {
		if _, err := store.AddNode(db.KindIntent, map[string]any{
			"summary": "占满队列的方向 " + strconv.Itoa(i),
		}, 5, "open", "planner", nil); err != nil {
			t.Fatal(err)
		}
	}
	recorded, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: dbTask.ExplorationID,
		VulnClass: "SQL Injection", Name: "order search injection", Severity: "high",
		Summary: "搜索接口可注入并读出其他用户订单", TriageState: "verifying",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c3ConfirmFinding(t, s, recorded)

	followups, err := pg.FindingFollowups(recorded.FindingID)
	if err != nil || len(followups) != 1 {
		t.Fatalf("followups = %+v err=%v", followups, err)
	}
	if followups[0].State != db.FindingFollowupDeferred || followups[0].IntentID != 0 {
		t.Fatalf("followup bypassed the cap: %+v", followups[0])
	}
	if !strings.Contains(followups[0].Reason, "上限") {
		t.Fatalf("deferral reason does not name the cap: %+v", followups[0])
	}
}

// Two assets on the same host are one target. Without the asset store the triage
// path counted them as two hosts and failed the continuation.
func TestC3TriageFollowupSetsAssetStoreForSameHostAssets(t *testing.T) {
	s, pg, taskIDString, taskID := c3TriageServer(t)
	dbTask, err := pg.GetTask(taskID)
	if err != nil || dbTask == nil {
		t.Fatalf("task row: %+v err=%v", dbTask, err)
	}
	_ = taskIDString
	as := pg.Assets()
	a1, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://shop.example.test/orders", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://shop.example.test/export", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: dbTask.ExplorationID,
		VulnClass: "SQL Injection", Name: "order export injection", Severity: "high",
		Summary: "导出接口可注入并读出其他租户订单", TriageState: "verifying",
		AssetIDs: []int64{a1, a2},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c3ConfirmFinding(t, s, recorded)

	followups, err := pg.FindingFollowups(recorded.FindingID)
	if err != nil || len(followups) != 1 {
		t.Fatalf("followups = %+v err=%v", followups, err)
	}
	if followups[0].State != db.FindingFollowupQueued || followups[0].IntentID <= 0 {
		t.Fatalf("same-host assets were misclassified as multiple hosts: %+v", followups[0])
	}
}
