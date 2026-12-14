package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestDeleteTaskCredentialReviewsCredentialObservations(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("credential observation delete", "review after delete", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if task.Store == nil {
		t.Fatal("task has no exploration store")
	}
	newCredential := func(role string) pgdb.TaskCredential {
		t.Helper()
		cred, err := m.pg.UpsertTaskCredential(pgdb.TaskCredential{
			TaskID: taskID, Role: role, Kind: "password", Username: "alice",
			SecretCipher: []byte{1, 2, 3}, SecretHash: role + "-hash", Protocol: "http",
		})
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	addObservation := func(identity, summary string) int64 {
		t.Helper()
		id, err := task.Store.AddNode(pgdb.KindFact, map[string]any{
			"fact_type": pgdb.FactTypeObservation, "summary": summary,
			"observation_context": pgdb.ObservationContext{
				Target: "app.example.test", Object: "invoice:7", Identity: identity,
				Channel: "http", Action: "GET /invoice/7", Result: "HTTP 200",
			},
		}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	cred := newCredential("http")
	credentialNode := addObservation("credential:"+strconv.FormatInt(cred.ID, 10), "credential can read invoice 7")
	userNode := addObservation("user:alice", "alice can read invoice 7")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	doDelete := func(cid int64) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete,
			"/api/tasks/"+task.ID+"/credentials/"+strconv.FormatInt(cid, 10), bytes.NewReader(nil))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode delete response: %v (%s)", err, rec.Body.String())
		}
		return rec.Code, out
	}

	code, response := doDelete(cred.ID)
	if code != http.StatusOK {
		t.Fatalf("delete credential status=%d body=%v", code, response)
	}
	if response["deleted"] != float64(cred.ID) {
		t.Fatalf("deleted field = %v, want %d", response["deleted"], cred.ID)
	}
	if response["review_marked"] != float64(1) {
		t.Fatalf("review_marked = %v, want 1", response["review_marked"])
	}
	if _, ok := response["review_error"]; ok {
		t.Fatalf("successful review reported an error: %v", response["review_error"])
	}
	state, reason, _ := pgdb.ReviewState(mustServerNode(t, task.Store, credentialNode))
	if state != pgdb.ObservationReviewNeedsReview || reason != "凭据 #"+strconv.FormatInt(cred.ID, 10)+" 已删除" {
		t.Fatalf("credential observation state=%q reason=%q", state, reason)
	}
	if state, _, _ := pgdb.ReviewState(mustServerNode(t, task.Store, userNode)); state == pgdb.ObservationReviewNeedsReview {
		t.Fatal("user identity observation was marked for review")
	}

	// Without an exploration store the deletion still succeeds and reports why the
	// review was skipped.
	other := newCredential("http-alt")
	store := task.Store
	task.Store = nil
	defer func() { task.Store = store }()
	code, response = doDelete(other.ID)
	if code != http.StatusOK || response["deleted"] != float64(other.ID) {
		t.Fatalf("delete without store status=%d body=%v", code, response)
	}
	if response["review_error"] != "探索图存储不可用" {
		t.Fatalf("review_error = %v", response["review_error"])
	}
}

func mustServerNode(t *testing.T, store *pgdb.ExplorationStore, id int64) *pgdb.Node {
	t.Helper()
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("get node %d: %+v err=%v", id, node, err)
	}
	return node
}
