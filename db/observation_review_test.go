package db

import (
	"encoding/json"
	"strconv"
	"testing"
)

func openObservationReviewDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	return d
}

func addObservationReviewNode(t *testing.T, store *ExplorationStore, kind string, payload map[string]any) int64 {
	t.Helper()
	id, err := store.AddNode(kind, payload, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("add %s node: %v", kind, err)
	}
	return id
}

func reviewNodeID(n int64) string { return strconv.FormatInt(n, 10) }

func TestClearNeedsReviewRestoresNode(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("observation review clear", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	nodeID := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "needs review",
	})
	triggerID := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "trigger observation",
	})
	marked, err := store.MarkNodesNeedsReview([]int64{nodeID}, "fixture review", triggerID)
	if err != nil || len(marked) != 1 {
		t.Fatalf("mark = %v err=%v", marked, err)
	}
	if state, _, _ := ReviewState(mustReviewNode(t, store, nodeID)); state != ObservationReviewNeedsReview {
		t.Fatalf("state = %q, want needs_review", state)
	}
	cleared, err := store.ClearNeedsReview([]int64{nodeID}, "operator rechecked", "alice@console")
	if err != nil || cleared != 1 {
		t.Fatalf("clear = %d err=%v", cleared, err)
	}
	node := mustReviewNode(t, store, nodeID)
	if state, reason, _ := ReviewState(node); state != "resolved" || reason != "operator rechecked" {
		t.Fatalf("resolved review = %q %q", state, reason)
	}
	var payload struct {
		ReviewState struct {
			State          string `json:"state"`
			ResolvedBy     string `json:"resolved_by"`
			PreviousReason string `json:"previous_reason"`
			TriggerNodeID  int64  `json:"trigger_node_id"`
			ResolvedAt     string `json:"resolved_at"`
		} `json:"review_state"`
		ReviewHistory []struct {
			State         string `json:"state"`
			Reason        string `json:"reason"`
			At            string `json:"at"`
			TriggerNodeID int64  `json:"trigger_node_id"`
		} `json:"review_history"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ReviewState.ResolvedBy != "alice@console" ||
		payload.ReviewState.PreviousReason != "fixture review" ||
		payload.ReviewState.TriggerNodeID != triggerID || payload.ReviewState.ResolvedAt == "" {
		t.Fatalf("resolved marker = %+v", payload.ReviewState)
	}
	if len(payload.ReviewHistory) != 1 {
		t.Fatalf("review history = %+v", payload.ReviewHistory)
	}
	prior := payload.ReviewHistory[0]
	if prior.State != ObservationReviewNeedsReview || prior.Reason != "fixture review" ||
		prior.At == "" || prior.TriggerNodeID != triggerID {
		t.Fatalf("prior marker was not preserved: %+v", prior)
	}
	if _, err := store.ClearNeedsReview([]int64{nodeID}, "operator rechecked", " "); err == nil {
		t.Fatal("clear without an operator was accepted")
	}
}

func TestMarkNodesNeedsReviewFollowsEvidenceRefs(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("observation evidence refs", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	observation := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "old session observation",
	})
	claim := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "claim cites the observation",
		"evidence_refs": []string{"node:" + reviewNodeID(observation)},
	})
	findingNode := addObservationReviewNode(t, store, KindFinding, map[string]any{
		"summary": "confirmed finding node",
	})
	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass,summary)
VALUES($1,$2,$3,$4) RETURNING id`,
		task.ID, findingNode, "test", "fixture finding").Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	dependent := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "claim cites the finding record",
		"evidence_refs": []string{"finding:" + reviewNodeID(findingID)},
	})
	transitive := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeHypothesis, "summary": "hypothesis cites the dependent claim",
		"evidence_refs": []string{"node:" + reviewNodeID(dependent)},
	})
	unrelated := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "unrelated observation",
	})

	marked, err := store.MarkNodesNeedsReview([]int64{observation, findingNode}, "旧实例", 0)
	if err != nil {
		t.Fatal(err)
	}
	markedSet := map[int64]bool{}
	for _, id := range marked {
		markedSet[id] = true
	}
	for _, id := range []int64{observation, claim, findingNode, dependent, transitive} {
		if !markedSet[id] {
			t.Fatalf("node %d was not marked: %v", id, marked)
		}
		state, _, trigger := ReviewState(mustReviewNode(t, store, id))
		if state != ObservationReviewNeedsReview || trigger != 0 {
			t.Fatalf("node %d state=%q trigger=%d", id, state, trigger)
		}
	}
	if markedSet[unrelated] {
		t.Fatalf("unrelated node %d was marked: %v", unrelated, marked)
	}
	if state, _, _ := ReviewState(mustReviewNode(t, store, unrelated)); state == ObservationReviewNeedsReview {
		t.Fatalf("unrelated node %d has a review marker", unrelated)
	}

	depNode := mustReviewNode(t, store, dependent)
	depPayload := ParseFactPayload(depNode.Payload)
	if depPayload.Summary != "claim cites the finding record" ||
		len(depPayload.EvidenceRefs) != 1 || depPayload.EvidenceRefs[0] != "finding:"+reviewNodeID(findingID) {
		t.Fatalf("dependent payload was rewritten: %s", depNode.Payload)
	}
	if payload := ParseFactPayload(mustReviewNode(t, store, observation).Payload); payload.Summary != "old session observation" {
		t.Fatalf("observation payload was rewritten: %s", mustReviewNode(t, store, observation).Payload)
	}
}

func TestObservationReviewIsTaskScoped(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	taskA, err := d.CreateTask("observation review A", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskA.ID)
	taskB, err := d.CreateTask("observation review B", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskB.ID)

	addSessionEvidence := func(store *ExplorationStore) (observation, claim int64) {
		t.Helper()
		observation = addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": "session observation",
			"observation_context": map[string]any{
				"target": "app.example", "instance": "pivot:p@111",
			},
		})
		claim = addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeClaim, "summary": "claim from session observation",
			"evidence_refs": []string{"node:" + reviewNodeID(observation)},
		})
		return observation, claim
	}
	storeA := d.Exploration(taskA.ExplorationID)
	obsA, claimA := addSessionEvidence(storeA)
	storeB := d.Exploration(taskB.ExplorationID)
	obsB, claimB := addSessionEvidence(storeB)

	marked, err := storeA.MarkObservationsNeedsReview(ObservationContext{
		Target: "app.example", Instance: "pivot:p@111",
	}, "会话替换", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 2 {
		t.Fatalf("task A marked = %v, want the observation and its dependent claim", marked)
	}
	for _, id := range []int64{obsB, claimB} {
		if state, _, _ := ReviewState(mustReviewNode(t, storeB, id)); state == ObservationReviewNeedsReview {
			t.Fatalf("task B node %d was marked by task A's review", id)
		}
	}

	marked, err = storeB.MarkObservationsNeedsReview(ObservationContext{
		Target: "app.example", Instance: "pivot:p@111",
	}, "会话替换", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(marked) != 2 {
		t.Fatalf("task B marked = %v", marked)
	}
	for _, id := range []int64{obsA, claimA} {
		state, _, _ := ReviewState(mustReviewNode(t, storeA, id))
		if state != ObservationReviewNeedsReview {
			t.Fatalf("task A node %d lost its review marker: %q", id, state)
		}
	}
}

func TestPivotObservationInstancesCoverAcceptedSpellings(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot observation aliases", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	const oldEpoch, newEpoch = 111, 222

	add := func(instance string) int64 {
		t.Helper()
		return addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": "session " + instance,
			"observation_context": map[string]any{
				"target": "10.0.0.5", "identity": "user:a", "object": "order:1",
				"channel": "http", "instance": instance,
			},
		})
	}
	canonicalOld := add(PivotObservationInstance("p", oldEpoch))
	prefixedOld := add("pivot:p")
	bareOld := add("p")
	canonicalNew := add(PivotObservationInstance("p", newEpoch))
	otherSession := add(PivotObservationInstance("q", oldEpoch))

	aliases := PivotObservationInstances("p", oldEpoch)
	if len(aliases) != 3 {
		t.Fatalf("aliases = %v, want canonical, prefixed and bare spellings", aliases)
	}
	marked, err := store.MarkPivotObservationsNeedsReview("p", oldEpoch, "会话替换", 0)
	if err != nil {
		t.Fatal(err)
	}
	markedSet := map[int64]bool{}
	for _, id := range marked {
		markedSet[id] = true
	}
	for _, id := range []int64{canonicalOld, prefixedOld, bareOld} {
		if !markedSet[id] {
			t.Fatalf("old instance node %d was not marked: %v", id, marked)
		}
	}
	for _, id := range []int64{canonicalNew, otherSession} {
		if markedSet[id] {
			t.Fatalf("another instance node %d was marked: %v", id, marked)
		}
		if state, _, _ := ReviewState(mustReviewNode(t, store, id)); state == ObservationReviewNeedsReview {
			t.Fatalf("another instance node %d has a review marker", id)
		}
	}
}

func mustReviewNode(t *testing.T, store *ExplorationStore, id int64) *Node {
	t.Helper()
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("node %d: %+v err=%v", id, node, err)
	}
	return node
}

func assertReviewMarked(t *testing.T, store *ExplorationStore, ids []int64, wantReason string) {
	t.Helper()
	for _, id := range ids {
		state, reason, trigger := ReviewState(mustReviewNode(t, store, id))
		if state != ObservationReviewNeedsReview || trigger != 0 {
			t.Fatalf("node %d state=%q trigger=%d, want %q", id, state, trigger, ObservationReviewNeedsReview)
		}
		if wantReason != "" && reason != wantReason {
			t.Fatalf("node %d review reason=%q, want %q", id, reason, wantReason)
		}
	}
}

func assertReviewUnmarked(t *testing.T, store *ExplorationStore, ids []int64) {
	t.Helper()
	for _, id := range ids {
		if state, reason, _ := ReviewState(mustReviewNode(t, store, id)); state != "" {
			t.Fatalf("node %d was marked for review: state=%q reason=%q", id, state, reason)
		}
	}
}

// Replacing a foothold with a newer instance epoch is the normal way a session
// ends. The replaced session's source fact, its observations and their
// dependents must be invalidated here, not only when the runtime guard later
// notices a mismatch on read.
func TestUpsertTaskFootholdReplacementMarksOldSession(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold-epoch-review")
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	const oldEpoch, newEpoch = 111, 222
	source := func(summary string) int64 {
		return addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": summary,
		})
	}
	observe := func(summary, target string, epoch int64) int64 {
		return addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": summary,
			"observation_context": map[string]any{
				"target": NormalizeObservationTarget(target), "instance": PivotObservationInstance("p", epoch),
			},
		})
	}
	oldSource := source("pivot p opened on the old instance")
	oldObservation := observe("old instance reached 10.0.0.5", "10.0.0.5:22", oldEpoch)
	dependent := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "claim built on the old instance",
		"observation_ids": []int64{oldObservation},
	})
	newSource := source("pivot p reopened on the new instance")
	newObservation := observe("new instance reached 10.0.0.6", "10.0.0.6:22", newEpoch)

	base := TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user",
		PivotName: "p", State: "active", InstanceEpoch: oldEpoch, SourceFactID: &oldSource,
	}
	if _, err := d.UpsertTaskFoothold(base); err != nil {
		t.Fatal(err)
	}
	next := base
	next.InstanceEpoch = newEpoch
	next.SourceFactID = &newSource
	row, err := d.UpsertTaskFoothold(next)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != "active" || row.InstanceEpoch != newEpoch || row.SourceFactID == nil || *row.SourceFactID != newSource {
		t.Fatalf("replacement row = %+v", row)
	}

	assertReviewMarked(t, store, []int64{oldSource, oldObservation, dependent},
		FootholdInstanceReviewReason("p", oldEpoch))
	assertReviewUnmarked(t, store, []int64{newSource, newObservation})

	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	states := map[int64]string{}
	for _, item := range rows {
		states[item.InstanceEpoch] = item.State
	}
	if len(rows) != 2 || states[oldEpoch] != "superseded" || states[newEpoch] != "active" {
		t.Fatalf("foothold rows = %+v", rows)
	}

	// A report from the instance that remains current must not invalidate it.
	if _, err := d.UpsertTaskFoothold(next); err != nil {
		t.Fatal(err)
	}
	assertReviewUnmarked(t, store, []int64{newSource, newObservation})
}

// A replacement in one task must not invalidate another task's session that
// happens to use the same pivot name and epoch.
func TestFootholdReplacementReviewIsTaskScoped(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	const oldEpoch, newEpoch = 111, 222
	type fixture struct {
		task        *Task
		assetID     int64
		store       *ExplorationStore
		base        TaskFoothold
		oldSource   int64
		observation int64
	}
	build := func(label string) fixture {
		t.Helper()
		task, assetID := newFootholdCredentialTestTask(t, d, label)
		store := d.Exploration(task.ExplorationID)
		source := addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": label + " session opened",
		})
		observation := addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": label + " reached 10.0.0.5",
			"observation_context": map[string]any{
				"target": "10.0.0.5", "instance": PivotObservationInstance("p", oldEpoch),
			},
		})
		return fixture{
			task: task, assetID: assetID, store: store,
			base: TaskFoothold{
				TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user",
				PivotName: "p", State: "active", InstanceEpoch: oldEpoch, SourceFactID: &source,
			},
			oldSource: source, observation: observation,
		}
	}
	taskA := build("foothold review scope A")
	taskB := build("foothold review scope B")
	defer d.DeleteTask(taskA.task.ID)
	defer d.DeleteTask(taskB.task.ID)
	for _, item := range []fixture{taskA, taskB} {
		if _, err := d.UpsertTaskFoothold(item.base); err != nil {
			t.Fatal(err)
		}
	}

	nextA := taskA.base
	nextA.InstanceEpoch = newEpoch
	if _, err := d.UpsertTaskFoothold(nextA); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, taskA.store, []int64{taskA.oldSource, taskA.observation},
		FootholdInstanceReviewReason("p", oldEpoch))
	assertReviewUnmarked(t, taskB.store, []int64{taskB.oldSource, taskB.observation})
	rowsB, err := d.ListTaskFootholds(taskB.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rowsB) != 1 || rowsB[0].State != "active" || rowsB[0].InstanceEpoch != oldEpoch {
		t.Fatalf("task B foothold changed by task A's replacement: %+v", rowsB)
	}

	nextB := taskB.base
	nextB.InstanceEpoch = newEpoch
	if _, err := d.UpsertTaskFoothold(nextB); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, taskB.store, []int64{taskB.oldSource, taskB.observation},
		FootholdInstanceReviewReason("p", oldEpoch))
}

// The findings and exploration_nodes id spaces are independent, so one
// finding:<id> reference can collide with a finding node id. ProofSources.Finding
// gives the findings row priority; the review must resolve the same way instead
// of invalidating the unrelated node that shares the number.
func TestFindingRefReviewPrefersFindingsRow(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("finding ref collision", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	boostNodeSequenceAboveFindings(t, d)
	rowOwner := addObservationReviewNode(t, store, KindFinding, map[string]any{"summary": "finding row owner"})
	sharedNumber := addObservationReviewNode(t, store, KindFinding, map[string]any{"summary": "finding sharing the row id"})
	addFindingWithExplicitID(t, d, task.ID, sharedNumber, rowOwner)

	citing := func(summary, ref string) int64 {
		return addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeClaim, "summary": summary, "evidence_refs": []string{ref},
		})
	}
	ref := "finding:" + reviewNodeID(sharedNumber)

	// The number names the findings row, whose node is rowOwner. The unrelated
	// finding node with the same number must not reach the citation.
	nodeCiter := citing("cites the finding node number", ref)
	if _, err := store.MarkNodesNeedsReview([]int64{sharedNumber}, "findings 节点失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewUnmarked(t, store, []int64{nodeCiter})

	rowCiter := citing("cites the findings row number", ref)
	if _, err := store.MarkNodesNeedsReview([]int64{rowOwner}, "findings 行失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, store, []int64{rowCiter}, "")

	// A number with no findings row falls back to a finding node id.
	legacyFinding := addObservationReviewNode(t, store, KindFinding, map[string]any{"summary": "finding node without a row"})
	legacyCiter := citing("cites a finding node without a row", "finding:"+reviewNodeID(legacyFinding))
	if _, err := store.MarkNodesNeedsReview([]int64{legacyFinding}, "finding 节点失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, store, []int64{legacyCiter}, "")

	// A number that names only a non-finding node is not a finding reference.
	fact := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "plain observation",
	})
	factCiter := citing("cites a non-finding node as a finding", "finding:"+reviewNodeID(fact))
	if _, err := store.MarkNodesNeedsReview([]int64{fact}, "观察失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewUnmarked(t, store, []int64{factCiter})
}

// A findings row owned by another task must not become evidence propagation for
// this task's nodes, even when its id equals one of them.
func TestFindingRefReviewStaysInsideTheTask(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	taskA, err := d.CreateTask("finding ref scope A", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskA.ID)
	taskB, err := d.CreateTask("finding ref scope B", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(taskB.ID)
	storeA := d.Exploration(taskA.ExplorationID)
	storeB := d.Exploration(taskB.ExplorationID)

	boostNodeSequenceAboveFindings(t, d)
	foreignNode := addObservationReviewNode(t, storeB, KindFinding, map[string]any{"summary": "task B finding"})
	// A findings row in task B whose id equals task A's fact node id.
	factNode := addObservationReviewNode(t, storeA, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "task A observation",
	})
	addFindingWithExplicitID(t, d, taskB.ID, factNode, foreignNode)
	citer := addObservationReviewNode(t, storeA, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "cites another task's findings row",
		"evidence_refs": []string{"finding:" + reviewNodeID(factNode)},
	})

	if _, err := storeA.MarkNodesNeedsReview([]int64{factNode}, "观察失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, storeA, []int64{factNode}, "")
	assertReviewUnmarked(t, storeA, []int64{citer})

	if _, err := storeB.MarkNodesNeedsReview([]int64{foreignNode}, "findings 节点失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, storeB, []int64{foreignNode}, "")
	assertReviewUnmarked(t, storeA, []int64{citer})

	// No findings row is visible from task A, so the number falls back to task
	// A's own finding node. The colliding row in task B must not hijack that
	// resolution either.
	localFinding := addObservationReviewNode(t, storeA, KindFinding, map[string]any{"summary": "task A finding node"})
	addFindingWithExplicitID(t, d, taskB.ID, localFinding, foreignNode)
	localCiter := addObservationReviewNode(t, storeA, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "cites the local finding node",
		"evidence_refs": []string{"finding:" + reviewNodeID(localFinding)},
	})
	if _, err := storeB.MarkNodesNeedsReview([]int64{foreignNode}, "findings 节点失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewUnmarked(t, storeA, []int64{localCiter})
	if _, err := storeA.MarkNodesNeedsReview([]int64{localFinding}, "finding 节点失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, storeA, []int64{localCiter}, "")

	// A direct source task is visible to ProofSources.Finding, so its findings
	// row takes priority over task A's colliding finding node too.
	inheritedCollision := addObservationReviewNode(t, storeA, KindFinding, map[string]any{"summary": "task A finding behind an inherited row"})
	addFindingWithExplicitID(t, d, taskB.ID, inheritedCollision, foreignNode)
	inheritedCiter := addObservationReviewNode(t, storeA, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "cites the inherited finding row number",
		"evidence_refs": []string{"finding:" + reviewNodeID(inheritedCollision)},
	})
	if _, err := d.Exec(`INSERT INTO task_relations(task_id, source_task_id) VALUES($1,$2)`,
		taskA.ID, taskB.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := storeA.MarkNodesNeedsReview([]int64{inheritedCollision}, "finding 节点失效", 0); err != nil {
		t.Fatal(err)
	}
	assertReviewUnmarked(t, storeA, []int64{inheritedCiter})
}

// A target recorded with one IPv6 spelling must match a later selector written
// with another spelling or with a port.
func TestObservationReviewMatchesEquivalentIPv6Targets(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("observation ipv6 target", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	const storageSpelling = "[2001:0DB8:0:0::1]:8443"
	if got := NormalizeObservationTarget(storageSpelling); got != "2001:db8::1" {
		t.Fatalf("normalized target = %q, want 2001:db8::1", got)
	}
	for i, selector := range []string{
		"2001:db8::1",
		"[2001:0db8::1]:443",
		"[2001:DB8:0:0::1]:8443",
		"2001:0db8::0001",
		" [2001:db8::1]:80 ",
	} {
		object := "service:" + reviewNodeID(int64(i))
		observation := addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": "IPv6 target " + selector,
			"observation_context": map[string]any{
				"target": NormalizeObservationTarget(storageSpelling), "object": object,
			},
		})
		marked, err := store.MarkObservationsNeedsReview(ObservationContext{
			Target: selector, Object: object,
		}, "目标重新验证", 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(marked) != 1 || marked[0] != observation {
			t.Fatalf("selector %q marked %v, want the observation recorded as %q",
				selector, marked, NormalizeObservationTarget(storageSpelling))
		}
	}
}

// A rebuilt entry instance archives the foothold rows of the old instance. Those
// archived sessions must be invalidated as well, even though no epoch
// replacement passes through UpsertTaskFoothold.
func TestSupersedeTaskFootholdsMarksArchivedSession(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold-supersede-review")
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	const oldEpoch = 111
	source := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "pivot p opened on the archived instance",
	})
	observation := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "archived instance reached 10.0.0.5",
		"observation_context": map[string]any{
			"target": "10.0.0.5", "instance": PivotObservationInstance("p", oldEpoch),
		},
	})
	dependent := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "claim built on the archived instance",
		"observation_ids": []int64{observation},
	})
	if _, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user",
		PivotName: "p", State: "active", InstanceEpoch: oldEpoch,
		EntryFingerprint: "old-entry", SourceFactID: &source,
	}); err != nil {
		t.Fatal(err)
	}

	// Restarting the same instance archives nothing.
	if n, err := d.SupersedeTaskFootholdsForAsset(task.ID, assetID, "p", "old-entry"); err != nil || n != 0 {
		t.Fatalf("same fingerprint superseded %d rows, err=%v", n, err)
	}
	if _, err := d.SupersedeTaskFootholdsForAsset(task.ID, assetID, "p", "new-entry"); err != nil {
		t.Fatal(err)
	}
	assertReviewMarked(t, store, []int64{source, observation, dependent},
		FootholdInstanceReviewReason("p", oldEpoch))
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != "superseded" {
		t.Fatalf("archived foothold rows = %+v", rows)
	}
}

// One pivot session can be recorded under more than one kind, each row with its
// own source fact. Archiving the session must invalidate every one of those
// facts, not just the first row the query returns.
func TestSupersedeTaskFootholdsMarksEverySourceFactOfSession(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold-supersede-sources")
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	const oldEpoch = 111
	source := func(summary string) int64 {
		return addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": summary,
		})
	}
	sshSource := source("pivot p opened as ssh")
	webshellSource := source("pivot p opened as webshell")
	observation := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "archived instance reached 10.0.0.5",
		"observation_context": map[string]any{
			"target": "10.0.0.5", "instance": PivotObservationInstance("p", oldEpoch),
		},
	})
	dependent := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "claim built on the archived instance",
		"observation_ids": []int64{observation},
	})
	for _, row := range []TaskFoothold{
		{
			TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user",
			PivotName: "p", State: "active", InstanceEpoch: oldEpoch,
			EntryFingerprint: "old-entry", SourceFactID: &sshSource,
		},
		{
			TaskID: task.ID, AssetID: assetID, Kind: "webshell", Privilege: "user",
			PivotName: "p", State: "active", InstanceEpoch: oldEpoch,
			EntryFingerprint: "old-entry", SourceFactID: &webshellSource,
		},
	} {
		if _, err := d.UpsertTaskFoothold(row); err != nil {
			t.Fatal(err)
		}
	}

	if n, err := d.SupersedeTaskFootholdsForAsset(task.ID, assetID, "p", "new-entry"); err != nil || n != 2 {
		t.Fatalf("superseded %d rows, err=%v", n, err)
	}
	assertReviewMarked(t, store, []int64{sshSource, webshellSource, observation, dependent},
		FootholdInstanceReviewReason("p", oldEpoch))
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("foothold rows = %+v", rows)
	}
	for _, row := range rows {
		if row.State != "superseded" {
			t.Fatalf("row %d state = %q", row.ID, row.State)
		}
	}
}

// A failed insert must undo the archive and the review of the old session, so a
// rejected registration does not leave the task without a live foothold.
func TestRegisterTaskFootholdRollsBackArchivedRowsOnInsertFailure(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold-register-rollback")
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)

	const oldEpoch, newEpoch = 111, 222
	source := func(summary string) int64 {
		return addObservationReviewNode(t, store, KindFact, map[string]any{
			"fact_type": FactTypeObservation, "summary": summary,
		})
	}
	oldSource := source("pivot p opened on the old instance")
	observation := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "old instance reached 10.0.0.5",
		"observation_context": map[string]any{
			"target": "10.0.0.5", "instance": PivotObservationInstance("p", oldEpoch),
		},
	})
	dependent := addObservationReviewNode(t, store, KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "claim built on the old instance",
		"observation_ids": []int64{observation},
	})
	newSource := source("pivot p opened on the new instance")

	old := TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user",
		PivotName: "p", State: "active", InstanceEpoch: oldEpoch,
		EntryFingerprint: "old-entry", SourceFactID: &oldSource,
	}
	if _, err := d.UpsertTaskFoothold(old); err != nil {
		t.Fatal(err)
	}

	next := old
	next.InstanceEpoch = newEpoch
	next.EntryFingerprint = "new-entry"
	next.SourceFactID = &newSource
	// The database rejects the state after the old rows were archived inside the
	// same transaction.
	next.State = "bogus"
	if _, err := d.RegisterTaskFoothold(next); err == nil {
		t.Fatal("registration with an invalid state succeeded")
	}

	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != "active" || rows[0].InstanceEpoch != oldEpoch {
		t.Fatalf("rollback left rows = %+v", rows)
	}
	assertReviewUnmarked(t, store, []int64{oldSource, observation, dependent})

	next.State = "active"
	row, err := d.RegisterTaskFoothold(next)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != "active" || row.InstanceEpoch != newEpoch || row.SourceFactID == nil || *row.SourceFactID != newSource {
		t.Fatalf("replacement row = %+v", row)
	}
	rows, err = d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	states := map[int64]string{}
	for _, item := range rows {
		states[item.InstanceEpoch] = item.State
	}
	if len(rows) != 2 || states[oldEpoch] != "superseded" || states[newEpoch] != "active" {
		t.Fatalf("foothold rows = %+v", rows)
	}
	assertReviewMarked(t, store, []int64{oldSource, observation, dependent},
		FootholdInstanceReviewReason("p", oldEpoch))
	assertReviewUnmarked(t, store, []int64{newSource})
}

// boostNodeSequenceAboveFindings advances the node id sequence past every
// findings id so a node added next cannot collide with an existing row when the
// test inserts a findings row with an explicit id.
func boostNodeSequenceAboveFindings(t *testing.T, d *DB) {
	t.Helper()
	var maxFinding, lastNode int64
	if err := d.QueryRow(`SELECT COALESCE(MAX(id),0) FROM findings`).Scan(&maxFinding); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT last_value FROM exploration_nodes_id_seq`).Scan(&lastNode); err != nil {
		t.Fatal(err)
	}
	if lastNode >= maxFinding {
		return
	}
	if _, err := d.Exec(`SELECT setval('exploration_nodes_id_seq', $1, true)`, maxFinding); err != nil {
		t.Fatal(err)
	}
}

// addFindingWithExplicitID writes a findings row under an id the caller chose so
// the findings and node id spaces collide on purpose.
func addFindingWithExplicitID(t *testing.T, d *DB, taskID, findingID, nodeID int64) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO findings(id, task_id, node_id, vulnclass, summary)
VALUES($1,$2,$3,$4,$5)`, findingID, taskID, nodeID, "test", "collision fixture"); err != nil {
		t.Fatalf("insert findings row %d: %v", findingID, err)
	}
	if _, err := d.Exec(`SELECT setval('findings_id_seq',
  GREATEST((SELECT last_value FROM findings_id_seq), $1), true)`, findingID); err != nil {
		t.Fatal(err)
	}
}

func TestClearNeedsReviewIgnoresOriginAndCheckpoint(t *testing.T) {
	d := openObservationReviewDB(t)
	defer d.Close()
	task, err := d.CreateTask("observation review filters", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	originID, err := store.AddNode(KindFact, map[string]any{
		"fact_type": FactTypeObservation, "summary": "origin", "review_state": map[string]any{"state": ObservationReviewNeedsReview, "reason": "fixture"},
	}, 5, StateOrigin, "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	checkpointID, err := store.AddNode(KindFact, map[string]any{
		"fact_type": FactTypeCheckpoint, "summary": "checkpoint", "review_state": map[string]any{"state": ObservationReviewNeedsReview, "reason": "fixture"},
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	cleared, err := store.ClearNeedsReview([]int64{originID, checkpointID}, "operator rechecked", "alice@console")
	if err != nil {
		t.Fatal(err)
	}
	if cleared != 0 {
		t.Fatalf("cleared %d origin/checkpoint markers", cleared)
	}
	for _, id := range []int64{originID, checkpointID} {
		if state, _, _ := ReviewState(mustReviewNode(t, store, id)); state != ObservationReviewNeedsReview {
			t.Fatalf("node %d state = %q, want untouched", id, state)
		}
	}
}
