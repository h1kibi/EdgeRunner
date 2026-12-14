package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTriageConfirmedCreatesFollowup(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("triage followup", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Assets().DeleteByTaskID(taskID)
		_ = m.pg.DeleteTask(taskID)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	dbTask, err := m.pg.GetTask(taskID)
	if err != nil || dbTask == nil {
		t.Fatalf("task row: %+v err=%v", dbTask, err)
	}
	recorded, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: dbTask.ExplorationID,
		VulnClass: "SQL Injection", Name: "order search injection", Severity: "high",
		Summary: "搜索接口可注入并读出其他用户订单", TriageState: "verifying",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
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
	followups, err := m.pg.FindingFollowups(recorded.FindingID)
	if err != nil || len(followups) != 1 || followups[0].State != db.FindingFollowupQueued {
		t.Fatalf("followups = %+v err=%v", followups, err)
	}
	if followups[0].IntentID <= 0 {
		t.Fatalf("followup has no intent: %+v", followups[0])
	}
}
