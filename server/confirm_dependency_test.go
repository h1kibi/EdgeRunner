package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The operator route confirms a dependency with the authenticated identity, not
// a model-supplied actor, and it must leave the same payload approval and policy
// audit row as the tool path.
func TestConfirmIntentDependencyRouteBindsOperator(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("dependency route", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode(db.KindIntent, map[string]any{
		"summary": "needs operator approval",
		"depends_on": []db.IntentDependencyGroup{{
			ID: "mfa", Mode: db.IntentDependencyHuman,
		}},
	}, 5, "open", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}

	taskID := strconv.FormatInt(task.ID, 10)
	m := &Manager{pg: d, tasks: map[string]*Task{taskID: {ID: taskID, Store: store}}}
	s := &Server{m: m}
	req := httptest.NewRequest(http.MethodPost,
		"/api/tasks/"+taskID+"/intents/"+strconv.FormatInt(intentID, 10)+"/dependencies/mfa/confirm",
		strings.NewReader(`{"reason":"操作者确认窗口"}`))
	req.SetPathValue("id", taskID)
	req.SetPathValue("iid", strconv.FormatInt(intentID, 10))
	req.SetPathValue("gid", "mfa")
	w := httptest.NewRecorder()
	s.confirmIntentDependency(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var group db.IntentDependencyGroupStatus
	if err := json.Unmarshal(w.Body.Bytes(), &group); err != nil {
		t.Fatal(err)
	}
	if !group.Approved || group.ApprovedBy != "console" {
		t.Fatalf("approved group = %+v", group)
	}
	changes, err := d.ListTaskPolicyChanges(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Kind != "intent_dependency_confirmed" ||
		changes[0].Operator != "console" || changes[0].Reason != "操作者确认窗口" {
		t.Fatalf("policy change = %+v", changes)
	}
}
