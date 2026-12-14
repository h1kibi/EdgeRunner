package db

import (
	"strings"
	"testing"
)

func TestUpsertTaskCredentialRotationMarksObservations(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential rotation review", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "http", Kind: "password", Username: "alice",
		SecretCipher: []byte{1}, SecretHash: "old-secret", Protocol: "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	observationID := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "old session can read invoice 7",
		"observation_context": ObservationContext{
			Target: "app.example.test", Object: "invoice:7", Channel: "http",
			Action: "GET /invoice/7", Result: "HTTP 200",
			Identity: "credential:" + reviewNodeID(cred.ID),
		},
	})

	// Re-writing the same secret is not a rotation.
	if _, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "http", Kind: "password", Username: "alice",
		SecretCipher: []byte{1}, SecretHash: "old-secret", Protocol: "http",
	}); err != nil {
		t.Fatal(err)
	}
	if state, _, _ := ReviewState(mustReviewNode(t, store, observationID)); state == ObservationReviewNeedsReview {
		t.Fatal("same secret marked observations for review")
	}

	if _, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "http", Kind: "password", Username: "alice",
		SecretCipher: []byte{2}, SecretHash: "new-secret", Protocol: "http",
	}); err != nil {
		t.Fatal(err)
	}
	state, reason, _ := ReviewState(mustReviewNode(t, store, observationID))
	if state != ObservationReviewNeedsReview || !strings.Contains(reason, "轮换") {
		t.Fatalf("rotated credential state=%q reason=%q", state, reason)
	}
	if body := ParseFactPayload(mustReviewNode(t, store, observationID).Payload); body.Summary != "old session can read invoice 7" {
		t.Fatalf("rotation review changed the observation body: %q", body.Summary)
	}
}

func TestReviewCredentialObservationsMarksOnlyMatchingIdentity(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential observation review", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "http", Kind: "password", Username: "alice",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "credential-review-hash", Protocol: "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	addObservation := func(summary string, ctx *ObservationContext) int64 {
		t.Helper()
		payload := map[string]any{
			"fact_type": FactTypeObservation, "summary": summary,
		}
		if ctx != nil {
			payload["observation_context"] = ctx
		}
		return addObservationReviewNode(t, store, KindFact, payload)
	}
	base := ObservationContext{
		Target: "app.example.test", Object: "invoice:7", Channel: "http",
		Action: "GET /invoice/7", Result: "HTTP 200",
	}
	credentialCtx := base
	credentialCtx.Identity = "credential:" + reviewNodeID(cred.ID)
	credentialID := addObservation("credential can read invoice 7", &credentialCtx)
	userCtx := base
	userCtx.Identity = "user:alice"
	userID := addObservation("alice can read invoice 7", &userCtx)
	historicalID := addObservation("observation recorded before context existed", nil)

	marked, err := store.ReviewCredentialObservations(cred.ID, "凭据轮换")
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 1 || marked[0] != credentialID {
		t.Fatalf("marked = %v, want only %d", marked, credentialID)
	}
	state, reason, trigger := ReviewState(mustReviewNode(t, store, credentialID))
	if state != ObservationReviewNeedsReview || reason != "凭据轮换" || trigger != 0 {
		t.Fatalf("credential observation state=%q reason=%q trigger=%d", state, reason, trigger)
	}
	for _, id := range []int64{userID, historicalID} {
		if state, _, _ := ReviewState(mustReviewNode(t, store, id)); state == ObservationReviewNeedsReview {
			t.Fatalf("node %d was marked for review", id)
		}
	}
	body := ParseFactPayload(mustReviewNode(t, store, credentialID).Payload)
	if body.Summary != "credential can read invoice 7" {
		t.Fatalf("review changed the observation body: %q", body.Summary)
	}
	if ctx := ObservationContextOf(mustReviewNode(t, store, credentialID)); ctx.Identity != credentialCtx.Identity || ctx.Object != base.Object {
		t.Fatalf("review changed the observation context: %+v", ctx)
	}

	// An empty reason falls back to the fixed invalidation text.
	secondID := addObservation("credential can read invoice 8", &credentialCtx)
	marked, err = store.ReviewCredentialObservations(cred.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 1 || marked[0] != secondID {
		t.Fatalf("empty-reason marked = %v, want only %d", marked, secondID)
	}
	if _, reason, _ := ReviewState(mustReviewNode(t, store, secondID)); reason != defaultCredentialReviewReason {
		t.Fatalf("empty reason recorded %q", reason)
	}
	marked, err = store.ReviewCredentialObservations(cred.ID, "再次复核")
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 0 {
		t.Fatalf("already marked observations were invalidated again: %v", marked)
	}

	marked, err = store.ReviewCredentialObservations(cred.ID+1_000_000, "不存在的凭据")
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 0 {
		t.Fatalf("unknown credential marked %v", marked)
	}
	if _, err := store.ReviewCredentialObservations(0, "无凭据"); err == nil {
		t.Fatal("zero credential id was accepted")
	}
}
