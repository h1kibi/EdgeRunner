package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pivot"
)

func TestObservationContextAndInvalidation(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("observation review", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "inspect order"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := store.AppendActivity(db.Activity{
		NodeID: &intentID, Kind: "tool_result", Tool: "http_request",
		Summary: "order 100 visible to user A",
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetOwnerNode(intentID)
	tool := ts.recordFact()
	source := `"source_activity_ids":[` + itoa64(activityID) + `]`

	first := callWrite(t, tool, `{
		"summary":"order 100 is readable by user A",
		"target_host":"shop.example.test","object":"order:100","identity":"user:a",
		"channel":"http","instance":"web-1","action":"GET /orders/100","result":"HTTP 200 with order body",
		`+source+`
	}`)
	if first.IsError {
		t.Fatalf("record observation: %s", first.Flatten())
	}
	firstID := parseRecordedID(t, first.Flatten())
	firstNode, err := store.GetNode(firstID)
	if err != nil || firstNode == nil {
		t.Fatalf("first node: %+v err=%v", firstNode, err)
	}
	ctx := db.ObservationContextOf(firstNode)
	if ctx.Target != "shop.example.test" || ctx.Object != "order:100" || ctx.Identity != "user:a" ||
		ctx.Channel != "http" || ctx.Instance != "web-1" || ctx.Action != "GET /orders/100" ||
		!strings.Contains(ctx.Result, "HTTP 200") {
		t.Fatalf("observation context = %+v", ctx)
	}

	claim := callWrite(t, tool, `{
		"fact_type":"claim","summary":"order visibility is not authorized",
		"observation_ids":[`+itoa64(firstID)+`],`+source+`
	}`)
	if claim.IsError {
		t.Fatalf("record dependent claim: %s", claim.Flatten())
	}
	claimID := parseRecordedID(t, claim.Flatten())

	contradiction := callWrite(t, tool, `{
		"summary":"user A with the same identity now receives 403 for order 100",
		"target_host":"shop.example.test","object":"order:100","identity":"user:a",
		"channel":"http","instance":"web-1","action":"GET /orders/100","result":"HTTP 403",
		"invalidates_ids":[`+itoa64(firstID)+`],`+source+`
	}`)
	if contradiction.IsError {
		t.Fatalf("record contradiction: %s", contradiction.Flatten())
	}
	if !strings.Contains(contradiction.Flatten(), "review_marked:") {
		t.Fatalf("contradiction receipt lacks review ids: %s", contradiction.Flatten())
	}
	for _, id := range []int64{firstID, claimID} {
		node, err := store.GetNode(id)
		if err != nil || node == nil {
			t.Fatalf("node %d: %+v err=%v", id, node, err)
		}
		state, reason, trigger := db.ReviewState(node)
		if state != db.ObservationReviewNeedsReview {
			t.Fatalf("node %d review state = %q want needs_review", id, state)
		}
		if !strings.Contains(reason, "被新事实") || trigger <= 0 {
			t.Fatalf("node %d review reason=%q trigger=%d", id, reason, trigger)
		}
		// History is retained: the summary is not rewritten by invalidation.
		if strings.TrimSpace(db.ParseFactPayload(node.Payload).Summary) == "" {
			t.Fatalf("node %d lost its historical summary", id)
		}
	}
	contradictionID := parseRecordedID(t, contradiction.Flatten())
	if state, _, _ := db.ReviewState(mustNode(t, store, contradictionID)); state == db.ObservationReviewNeedsReview {
		t.Fatal("the new observation marked itself for review")
	}
	if compact := compactNode(mustNode(t, store, firstID)); compact["review_state"] != db.ObservationReviewNeedsReview {
		t.Fatalf("compact node omits review state: %#v", compact)
	}
}

func TestObservationReviewSelectorKeepsOtherIdentitiesAndObjects(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("observation selectors", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	activityID, err := store.AppendActivity(db.Activity{Kind: "tool_result", Tool: "http_request", Summary: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	source := []int64{activityID}
	add := func(summary string, ctx db.ObservationContext) int64 {
		t.Helper()
		id, err := store.AddNode(db.KindFact, map[string]any{
			"fact_type": db.FactTypeObservation, "summary": summary,
			"observation_context": ctx, "source_activity_ids": source,
		}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatalf("add observation: %v", err)
		}
		return id
	}
	base := db.ObservationContext{
		Target: "app.example.test", Channel: "http", Instance: "app-0", Action: "GET /invoice/7",
	}
	userA := base
	userA.Object, userA.Identity = "invoice:7", "credential:11"
	userB := base
	userB.Object, userB.Identity = "invoice:7", "credential:12"
	otherObject := base
	otherObject.Object, otherObject.Identity = "invoice:8", "credential:11"
	aID := add("A can read invoice 7", userA)
	bID := add("B can read invoice 7", userB)
	oID := add("A cannot read invoice 8", otherObject)

	marked, err := store.MarkObservationsNeedsReview(db.ObservationContext{
		Target: "app.example.test", Object: "invoice:7", Identity: "credential:11",
		Channel: "http", Instance: "app-0", Action: "GET /invoice/7",
	}, "凭据 11 已轮换", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 1 || marked[0] != aID {
		t.Fatalf("marked = %v, want only %d", marked, aID)
	}
	for _, tc := range []struct {
		id   int64
		want bool
	}{{aID, true}, {bID, false}, {oID, false}} {
		state, _, _ := db.ReviewState(mustNode(t, store, tc.id))
		if (state == db.ObservationReviewNeedsReview) != tc.want {
			t.Fatalf("node %d review state=%q want needs_review=%v", tc.id, state, tc.want)
		}
	}

	// Instance change: the same objects and identities on a rebuilt instance must
	// be re-checked; the old instance's observations stay as history.
	sameInstance := base
	sameInstance.Object, sameInstance.Identity = "invoice:9", "credential:11"
	sameInstance.Instance = "app-1"
	oldID := add("old container observation", sameInstance)
	newInstance := sameInstance
	newInstance.Instance = "app-2"
	newID := add("rebuilt container observation", newInstance)
	marked, err = store.MarkObservationsNeedsReview(db.ObservationContext{Instance: "app-1"},
		"实例 app-1 已重建", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 1 || marked[0] != oldID {
		t.Fatalf("instance review marked = %v, want only %d", marked, oldID)
	}
	if state, _, _ := db.ReviewState(mustNode(t, store, newID)); state == db.ObservationReviewNeedsReview {
		t.Fatal("new instance observation was invalidated by an old-instance selector")
	}
}

func TestTargetClosureMarksPriorObservationsForReview(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("target closure review", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	activityID, err := store.AppendActivity(db.Activity{Kind: "tool_result", Tool: "http_request", Summary: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	tool := ts.recordFact()
	source := `"source_activity_ids":[` + itoa64(activityID) + `]`
	prior := callWrite(t, tool, `{"summary":"admin endpoint returns 200","target_host":"10.9.9.9:8443",
		"object":"/admin","identity":"anonymous","channel":"http","instance":"host-1",
		"action":"GET /admin","result":"HTTP 200",`+source+`}`)
	if prior.IsError {
		t.Fatalf("prior observation: %s", prior.Flatten())
	}
	priorID := parseRecordedID(t, prior.Flatten())
	if got := db.ObservationContextOf(mustNode(t, store, priorID)).Target; got != "10.9.9.9" {
		t.Fatalf("prior observation target = %q, want the closure host form", got)
	}
	closed := callWrite(t, tool, `{"summary":"host exhausted","fact_type":"observation",
		"progress_event":"target_closed","target_host":"10.9.9.9",`+source+`}`)
	if closed.IsError {
		t.Fatalf("close target: %s", closed.Flatten())
	}
	closedID := parseRecordedID(t, closed.Flatten())
	if state, reason, _ := db.ReviewState(mustNode(t, store, priorID)); state != db.ObservationReviewNeedsReview ||
		!strings.Contains(reason, "目标已收口") {
		t.Fatalf("prior observation state=%q reason=%q", state, reason)
	}
	if state, _, _ := db.ReviewState(mustNode(t, store, closedID)); state == db.ObservationReviewNeedsReview {
		t.Fatal("closing fact marked itself for review")
	}
}

func TestTransientFailureKeepsPriorObservationCurrent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("transient failure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "probe endpoint"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := store.AppendActivity(db.Activity{NodeID: &intentID, Kind: "tool_result", Tool: "http_request", Summary: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetOwnerNode(intentID)
	tool := ts.recordFact()
	source := `"source_activity_ids":[` + itoa64(activityID) + `]`
	ok := callWrite(t, tool, `{"summary":"health endpoint answers","target_host":"api.example.test",
		"object":"/health","identity":"anonymous","channel":"http","instance":"api-1",
		"action":"GET /health","result":"HTTP 200",`+source+`}`)
	if ok.IsError {
		t.Fatalf("healthy observation: %s", ok.Flatten())
	}
	okID := parseRecordedID(t, ok.Flatten())

	// A timeout is evidence about this attempt, not proof that the earlier
	// observation is wrong. It must not automatically invalidate the old fact.
	failed := callWrite(t, tool, `{"summary":"health endpoint timed out during this attempt",
		"target_host":"api.example.test","object":"/health","identity":"anonymous",
		"channel":"http","instance":"api-1","action":"GET /health",
		"result":"timeout after 10s (attempt only)",`+source+`}`)
	if failed.IsError {
		t.Fatalf("transient failure observation: %s", failed.Flatten())
	}
	failedID := parseRecordedID(t, failed.Flatten())
	if state, _, _ := db.ReviewState(mustNode(t, store, okID)); state == db.ObservationReviewNeedsReview {
		t.Fatal("a transient failure invalidated the prior observation without an explicit contradiction")
	}
	if got := db.ObservationContextOf(mustNode(t, store, failedID)).Result; !strings.Contains(got, "timeout") {
		t.Fatalf("failure result = %q, want the timeout attempt preserved", got)
	}
}

func TestRecordFactCanonicalizesPivotSessionInstance(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot observation instance", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	activityID, err := store.AppendActivity(db.Activity{Kind: "tool_result", Tool: "http_request", Summary: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	manager := pivot.NewManager(pivot.Config{})
	defer manager.Shutdown()
	openTestFootholdSession(t, manager, "p")
	session, ok := manager.Get("p")
	if !ok || session == nil {
		t.Fatal("pivot test session missing")
	}
	liveEpoch := session.StartedAt.UnixNano()
	oldEpoch := liveEpoch - 1

	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetPivotManager(manager)
	tool := ts.recordFact()
	source := `"source_activity_ids":[` + itoa64(activityID) + `]`

	cases := []struct {
		instance string
		want     string
	}{
		{"p", db.PivotObservationInstance("p", liveEpoch)},
		{"pivot:p", db.PivotObservationInstance("p", liveEpoch)},
		{db.PivotObservationInstance("p", oldEpoch), db.PivotObservationInstance("p", oldEpoch)},
		{"container-7", "container-7"},
		{"pivot:missing", "pivot:missing"},
	}
	for _, tc := range cases {
		res := callWrite(t, tool, `{"summary":"instance spelling test","target_host":"10.0.0.5",
			"channel":"http","instance":"`+tc.instance+`",`+source+`}`)
		if res.IsError {
			t.Fatalf("record instance %q: %s", tc.instance, res.Flatten())
		}
		got := db.ObservationContextOf(mustNode(t, store, parseRecordedID(t, res.Flatten()))).Instance
		if got != tc.want {
			t.Fatalf("instance %q recorded as %q, want %q", tc.instance, got, tc.want)
		}
	}
}

func mustNode(t *testing.T, store *db.ExplorationStore, id int64) *db.Node {
	t.Helper()
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("node %d: %+v err=%v", id, node, err)
	}
	return node
}
