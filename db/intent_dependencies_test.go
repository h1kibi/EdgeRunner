package db

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func intentDependencyFixture(t *testing.T) (*DB, *Task, *ExplorationStore) {
	t.Helper()
	d := notifyTestDB(t)
	task, err := d.CreateTask("intent dependency", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, task, d.Exploration(task.ExplorationID)
}

func resolveDependencyPayload(t *testing.T, d *DB, taskID int64, payload map[string]any) IntentDependencyStatus {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	status, err := ResolveIntentDependencies(d, taskID, raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func dependencyGroupStatus(t *testing.T, status IntentDependencyStatus, id string) IntentDependencyGroupStatus {
	t.Helper()
	for _, group := range status.Groups {
		if group.ID == id {
			return group
		}
	}
	t.Fatalf("group %q missing from %+v", id, status)
	return IntentDependencyGroupStatus{}
}

func TestIntentDependenciesAllAndAny(t *testing.T) {
	d, task, store := intentDependencyFixture(t)
	metGoal, err := store.AddNode(KindGoal, map[string]any{"text": "met"}, 5, "met", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	openGoal, err := store.AddNode(KindGoal, map[string]any{"text": "open"}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "dep-pivot", State: "active",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app", Privilege: "user",
		Status: CapabilityHeld, Channel: "pivot:dep-pivot", EvidenceRefs: []string{"fixture:1"},
	}); err != nil {
		t.Fatal(err)
	}
	okCredential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "reader", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "app",
		Protocol: "ssh", Health: "ok", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "app", Privilege: "user",
		Status: CapabilityRequired, Channel: "unknown",
		Preconditions: []string{fmt.Sprintf("credential:%d", okCredential.ID)},
	}); err != nil {
		t.Fatal(err)
	}

	allSatisfied := resolveDependencyPayload(t, d, task.ID, map[string]any{
		"depends_on": []IntentDependencyGroup{{
			ID: "chain", Mode: IntentDependencyAll,
			Refs: []string{fmt.Sprintf("goal:%d", metGoal), "capability:ssh_shell@app"},
		}},
	})
	if allSatisfied.State != IntentDependencyReady {
		t.Fatalf("all satisfied state = %q: %+v", allSatisfied.State, allSatisfied)
	}
	for _, group := range allSatisfied.Groups {
		for _, condition := range group.Conditions {
			if condition.State != IntentDependencySatisfied {
				t.Fatalf("condition = %+v", condition)
			}
		}
	}

	allUnmet := resolveDependencyPayload(t, d, task.ID, map[string]any{
		"depends_on": []IntentDependencyGroup{{
			ID: "chain", Mode: IntentDependencyAll,
			Refs: []string{fmt.Sprintf("goal:%d", metGoal), "capability:db_read@app"},
		}},
	})
	if allUnmet.State != IntentDependencyUnmet {
		t.Fatalf("all unmet state = %q: %+v", allUnmet.State, allUnmet)
	}

	anySatisfied := resolveDependencyPayload(t, d, task.ID, map[string]any{
		"depends_on": []IntentDependencyGroup{{
			ID: "entry", Mode: IntentDependencyAny,
			Refs: []string{fmt.Sprintf("goal:%d", openGoal), "capability:ssh_shell@app"},
		}},
	})
	if anySatisfied.State != IntentDependencyReady {
		t.Fatalf("any satisfied state = %q: %+v", anySatisfied.State, anySatisfied)
	}

	allUnknown := resolveDependencyPayload(t, d, task.ID, map[string]any{
		"depends_on": []IntentDependencyGroup{{
			ID: "entry", Mode: IntentDependencyAny,
			Refs: []string{"capability:missing@app", "fact:99999999"},
		}},
	})
	if allUnknown.State != IntentDependencyUnknown {
		t.Fatalf("any unknown state = %q: %+v", allUnknown.State, allUnknown)
	}
}

func TestIntentDependencyHumanApprovalUnlocksIntent(t *testing.T) {
	d, task, store := intentDependencyFixture(t)
	intentID, err := store.AddNode(KindIntent, map[string]any{
		"summary": "wait for operator",
		"depends_on": []IntentDependencyGroup{{
			ID: "mfa", Mode: IntentDependencyHuman,
		}},
	}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	status, err := ResolveIntentDependencies(d, task.ID, node.Payload, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status.State != IntentDependencyWaitingForHuman || status.Reason == "" {
		t.Fatalf("unapproved human state = %+v", status)
	}
	if err := store.UpdateIntentPayloadFields(intentID, map[string]any{
		"dependency_approvals": map[string]any{
			"mfa": IntentDependencyApproval{Actor: "mainagent", At: time.Now().UTC().Format(time.RFC3339), Note: "operator confirmed"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	node, err = store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	status, err = ResolveIntentDependencies(d, task.ID, node.Payload, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status.State != IntentDependencyReady {
		t.Fatalf("approved human state = %+v", status)
	}
	group := dependencyGroupStatus(t, status, "mfa")
	if !group.Approved || group.ApprovedBy != "mainagent" || group.State != IntentDependencySatisfied {
		t.Fatalf("approved group = %+v", group)
	}
}

func TestIntentDependencyConditionStates(t *testing.T) {
	d, task, store := intentDependencyFixture(t)
	metGoal, err := store.AddNode(KindGoal, map[string]any{"text": "met"}, 5, "met", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	openGoal, err := store.AddNode(KindGoal, map[string]any{"text": "open"}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	locked, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "locked", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "app",
		Protocol: "ssh", Health: "locked", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "dep-cleaned", State: "cleaned",
	}); err != nil {
		t.Fatal(err)
	}
	needsReview, err := store.AddNode(KindFact, map[string]any{
		"summary": "stale observation",
		"review_state": map[string]any{
			"state": ObservationReviewNeedsReview, "reason": "fixture",
		},
	}, 3, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	blockedIntent, err := store.AddNode(KindIntent, map[string]any{"summary": "blocked upstream"}, 5, "blocked", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "old_shell", Subject: "app", Status: CapabilityClosed,
		Reason: "fixture closed", EvidenceRefs: []string{"fixture:closed"},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		ref  string
		want string
	}{
		{"goal met", fmt.Sprintf("goal:%d", metGoal), IntentDependencySatisfied},
		{"goal open", fmt.Sprintf("goal:%d", openGoal), IntentDependencyUnmet},
		{"credential locked", fmt.Sprintf("credential:%d", locked.ID), IntentDependencyConflict},
		{"channel cleaned", "channel:dep-cleaned", IntentDependencyExpired},
		{"capability closed", "capability:old_shell@app", IntentDependencyExpired},
		{"fact needs review", fmt.Sprintf("fact:%d", needsReview), IntentDependencyExpired},
		{"intent blocked", fmt.Sprintf("intent:%d", blockedIntent), IntentDependencyConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status := resolveDependencyPayload(t, d, task.ID, map[string]any{
				"depends_on": []IntentDependencyGroup{{
					ID: "condition", Mode: IntentDependencyAll, Refs: []string{tc.ref},
				}},
			})
			group := dependencyGroupStatus(t, status, "condition")
			if group.State != tc.want {
				t.Fatalf("ref %s state = group %q, want %q: %+v", tc.ref, group.State, tc.want, group)
			}
			if tc.want == IntentDependencySatisfied {
				if status.State != IntentDependencyReady {
					t.Fatalf("ref %s overall = %q, want ready", tc.ref, status.State)
				}
			} else if status.State != tc.want {
				t.Fatalf("ref %s overall = %q, want %q", tc.ref, status.State, tc.want)
			}
		})
	}
}

func TestIntentDependencyConflictOutranksExpired(t *testing.T) {
	d, task, _ := intentDependencyFixture(t)
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "dep-expired", State: "expired",
	}); err != nil {
		t.Fatal(err)
	}
	locked, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "locked", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "app",
		Protocol: "ssh", Health: "locked", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	status := resolveDependencyPayload(t, d, task.ID, map[string]any{
		"depends_on": []IntentDependencyGroup{{
			ID: "mix", Mode: IntentDependencyAll,
			Refs: []string{"channel:dep-expired", fmt.Sprintf("credential:%d", locked.ID)},
		}},
	})
	if status.State != IntentDependencyConflict {
		t.Fatalf("mixed state = %q: %+v", status.State, status)
	}
}

func TestIntentDependencyCredentialCooldownUsesInjectedClock(t *testing.T) {
	d, task, _ := intentDependencyFixture(t)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "cooling", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "app",
		Protocol: "ssh", Health: "ok", SecretHash: "cooldown-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	cooldown := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := d.Exec(`UPDATE task_credentials SET cooldown_until=$2 WHERE task_id=$1 AND id=$3`,
		task.ID, cooldown, cred.ID); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"depends_on": []IntentDependencyGroup{{
			ID: "cooling", Mode: IntentDependencyAll,
			Refs: []string{fmt.Sprintf("credential:%d", cred.ID)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, err := ResolveIntentDependencies(d, task.ID, payload, cooldown.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if group := dependencyGroupStatus(t, status, "cooling"); group.State != IntentDependencyUnmet {
		t.Fatalf("state before cooldown ends = %q: %+v", group.State, group)
	}
	if status.State != IntentDependencyUnmet {
		t.Fatalf("overall before cooldown ends = %q", status.State)
	}

	status, err = ResolveIntentDependencies(d, task.ID, payload, cooldown)
	if err != nil {
		t.Fatal(err)
	}
	if group := dependencyGroupStatus(t, status, "cooling"); group.State != IntentDependencySatisfied {
		t.Fatalf("state at cooldown boundary = %q: %+v", group.State, group)
	}
	if status.State != IntentDependencyReady {
		t.Fatalf("overall at cooldown boundary = %q", status.State)
	}
}

func TestIntentDependencyTerminalIntentStatesExpire(t *testing.T) {
	d, task, store := intentDependencyFixture(t)
	makeIntent := func(state string) int64 {
		t.Helper()
		id, err := store.AddNode(KindIntent, map[string]any{"summary": state}, 5, state, "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	exhausted := makeIntent("exhausted")
	stopped := makeIntent("stopped")
	blocked := makeIntent("blocked")
	for _, tc := range []struct {
		ref  int64
		want string
	}{
		{exhausted, IntentDependencyExpired},
		{stopped, IntentDependencyExpired},
		{blocked, IntentDependencyConflict},
	} {
		status := resolveDependencyPayload(t, d, task.ID, map[string]any{
			"depends_on": []IntentDependencyGroup{{
				ID: "terminal", Mode: IntentDependencyAll,
				Refs: []string{fmt.Sprintf("intent:%d", tc.ref)},
			}},
		})
		if group := dependencyGroupStatus(t, status, "terminal"); group.State != tc.want {
			t.Fatalf("intent %d state = %q, want %q: %+v", tc.ref, group.State, tc.want, group)
		}
		if status.State != tc.want {
			t.Fatalf("intent %d overall = %q, want %q", tc.ref, status.State, tc.want)
		}
	}
}

func TestFrontierSkipsFutureDependencyWait(t *testing.T) {
	_, _, store := intentDependencyFixture(t)
	goalID, err := store.AddNode(KindGoal, map[string]any{"text": "open"}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddNode(KindIntent, map[string]any{
		"summary":                    "waiting downstream",
		"dependency_wait_until_unix": time.Now().Add(time.Hour).Unix(),
		"depends_on":                 []IntentDependencyGroup{{ID: "g", Mode: IntentDependencyAll, Refs: []string{fmt.Sprintf("goal:%d", goalID)}}},
	}, 9, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	frontier, err := store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range frontier {
		if node.ID == intentID {
			t.Fatalf("future dependency wait appeared in frontier: %+v", node)
		}
	}
	claimable, err := store.FrontierForClaim(10)
	if err != nil {
		t.Fatal(err)
	}
	claimFound := false
	for _, node := range claimable {
		if node.ID == intentID {
			claimFound = true
		}
	}
	if !claimFound {
		t.Fatal("dependency-waiting intent was hidden from the claim loop")
	}
	if err := store.UpdateIntentPayloadFields(intentID, map[string]any{"dependency_wait_until_unix": 0}); err != nil {
		t.Fatal(err)
	}
	frontier, err = store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, node := range frontier {
		if node.ID == intentID {
			found = true
		}
	}
	if !found {
		t.Fatal("due dependency wait did not return to frontier")
	}
}
