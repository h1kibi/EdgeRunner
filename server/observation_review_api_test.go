package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestClearObservationReviewsRecordsOperatorActivity(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("observation review clear", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if task.Store == nil {
		t.Fatal("task has no exploration store")
	}
	nodeID, err := task.Store.AddNode(pgdb.KindFact, map[string]any{
		"fact_type": pgdb.FactTypeObservation, "summary": "needs review",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if marked, err := task.Store.MarkNodesNeedsReview([]int64{nodeID}, "fixture review", 0); err != nil || len(marked) != 1 {
		t.Fatalf("mark = %v err=%v", marked, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reason := "操作者已重新确认"
	body := fmt.Sprintf(`{"ids":[%d],"reason":%q}`, nodeID, reason)
	req := httptest.NewRequest(http.MethodPost,
		"/api/tasks/"+task.ID+"/observation-reviews/clear", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Cleared int64   `json:"cleared"`
		IDs     []int64 `json:"ids"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Cleared != 1 || len(response.IDs) != 1 || response.IDs[0] != nodeID {
		t.Fatalf("clear response = %+v", response)
	}

	node, err := task.Store.GetNode(nodeID)
	if err != nil || node == nil {
		t.Fatalf("node: %+v err=%v", node, err)
	}
	if state, clearedReason, _ := pgdb.ReviewState(node); state != "resolved" || clearedReason != reason {
		t.Fatalf("resolved state=%q reason=%q", state, clearedReason)
	}
	var resolvedBy, priorReason string
	if err := m.pg.QueryRow(`SELECT COALESCE(payload->'review_state'->>'resolved_by',''),
       COALESCE(payload->'review_history'->0->>'reason','')
  FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&resolvedBy, &priorReason); err != nil {
		t.Fatal(err)
	}
	if resolvedBy != "EdgeRunner（共享管理员）" || priorReason != "fixture review" {
		t.Fatalf("resolved_by=%q history reason=%q", resolvedBy, priorReason)
	}

	var worker, kind, summary, detail string
	if err := m.pg.QueryRow(`SELECT COALESCE(worker,''), COALESCE(kind,''), COALESCE(summary,''), COALESCE(detail,'')
  FROM activity WHERE exploration_id=$1 AND kind='observation_review_cleared' ORDER BY id DESC LIMIT 1`,
		task.ExpID).Scan(&worker, &kind, &summary, &detail); err != nil {
		t.Fatalf("clear activity: %v", err)
	}
	if worker != "EdgeRunner（共享管理员）" || kind != "observation_review_cleared" ||
		summary != reason || detail != fmt.Sprintf("[%d]", nodeID) {
		t.Fatalf("clear activity = worker %q kind %q summary %q detail %q", worker, kind, summary, detail)
	}
}
