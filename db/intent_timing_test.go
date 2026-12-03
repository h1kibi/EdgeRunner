package db

import (
	"testing"
	"time"
)

func TestIntentPhaseTimingIsMutuallyExclusive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "timing")
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	id, err := s.AddIntent(map[string]any{"summary": "timing fixture"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	var initial time.Time
	if err := d.QueryRow(`SELECT phase_started_at FROM intent_phase_timing WHERE intent_id=$1`, id).Scan(&initial); err != nil {
		t.Fatal(err)
	}

	base := time.Now()
	steps := []struct {
		phase string
		at    time.Time
	}{
		{IntentPhaseActive, base},
		{IntentPhaseSettling, base.Add(2 * time.Second)},
		{IntentPhasePaused, base.Add(3 * time.Second)},
		{IntentPhaseQueued, base.Add(5 * time.Second)},
		{IntentPhaseActive, base.Add(6 * time.Second)},
		{"", base.Add(8 * time.Second)},
	}
	for _, step := range steps {
		if err := s.transitionIntentPhase(id, step.phase, step.at); err != nil {
			t.Fatalf("transition to %q: %v", step.phase, err)
		}
	}

	timing, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if !timing.Segmentable {
		t.Fatal("timing row not created")
	}
	wantQueued := base.Sub(initial).Milliseconds() + 1000
	if timing.QueuedMS != wantQueued {
		t.Fatalf("queued=%d want %d", timing.QueuedMS, wantQueued)
	}
	if timing.ActiveMS != 4000 || timing.PausedMS != 2000 || timing.SettlingMS != 1000 || timing.RetryWaitMS != 0 {
		t.Fatalf("buckets = %+v", timing)
	}
	if timing.CurrentPhase != "" {
		t.Fatalf("terminal timing still has open phase %q", timing.CurrentPhase)
	}
	total := timing.QueuedMS + timing.ActiveMS + timing.PausedMS + timing.SettlingMS + timing.RetryWaitMS
	if timing.WallMS < total {
		t.Fatalf("wall=%d shorter than bucket sum %d", timing.WallMS, total)
	}
}

func TestIntentTimingRepeatedPhaseDoesNotReset(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "timing-repeat")
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	id, err := s.AddIntent(map[string]any{"summary": "repeat"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	if err := s.transitionIntentPhase(id, IntentPhaseActive, base); err != nil {
		t.Fatal(err)
	}
	if err := s.transitionIntentPhase(id, IntentPhaseActive, base.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.transitionIntentPhase(id, "", base.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	timing, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if timing.ActiveMS != 2000 {
		t.Fatalf("repeated phase reset the interval: active=%d want 2000", timing.ActiveMS)
	}
}

func TestIntentTimingLegacyRowIsNotSegmentable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "timing-legacy")
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	var id int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1,'intent','{"summary":"legacy"}'::jsonb,0,'done','planner') RETURNING id`, s.expID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	timing, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if timing.Segmentable || timing.WallMS != 0 {
		t.Fatalf("legacy intent timing = %+v", timing)
	}
}

func TestIntentTimingFollowsPublicStateAPIs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "timing-api")
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	id, err := s.AddIntent(map[string]any{"summary": "api fixture"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if queued, err := s.IntentTiming(id); err != nil || queued.CurrentPhase != IntentPhaseQueued {
		t.Fatalf("new intent phase = %+v err=%v", queued, err)
	}
	claimed, err := s.ClaimIntent(id, "worker-1")
	if err != nil || !claimed {
		t.Fatalf("claim = %v err=%v", claimed, err)
	}
	time.Sleep(60 * time.Millisecond)
	active, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if active.CurrentPhase != IntentPhaseActive || active.ActiveMS < 50 {
		t.Fatalf("active timing = %+v", active)
	}
	if err := s.SetIntentState(id, "blocked"); err != nil {
		t.Fatal(err)
	}
	blocked, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.CurrentPhase != IntentPhaseRetryWait || blocked.ActiveMS < 50 {
		t.Fatalf("blocked timing = %+v", blocked)
	}
	if err := s.SetIntentState(id, "open"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	done, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if done.CurrentPhase != "" || done.WallMS <= 0 || done.ActiveMS < 50 {
		t.Fatalf("terminal timing = %+v", done)
	}
}

func TestMarkIntentSettlingOpensFifthBucket(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "timing-settling")
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	id, err := s.AddIntent(map[string]any{"summary": "settle"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := s.ClaimIntent(id, "worker"); err != nil || !claimed {
		t.Fatalf("claim = %v err=%v", claimed, err)
	}
	if err := s.MarkIntentSettling(id); err != nil {
		t.Fatal(err)
	}
	timing, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if timing.CurrentPhase != IntentPhaseSettling {
		t.Fatalf("phase = %q", timing.CurrentPhase)
	}
	// A second settlement mark must not reset the open interval.
	if err := s.MarkIntentSettling(id); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	done, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if done.SettlingMS < 0 || done.CurrentPhase != "" {
		t.Fatalf("terminal = %+v", done)
	}
}

func TestAddIntentWithEdgesStartsQueued(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "timing-edges")
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	id, route, err := s.AddIntentWithEdges(map[string]any{"summary": "queued fixture"}, 0, nil, "planner", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	timing, err := s.IntentTiming(id)
	if err != nil {
		t.Fatal(err)
	}
	if !timing.Segmentable || timing.CurrentPhase != IntentPhaseQueued || route != id {
		t.Fatalf("timing=%+v route=%d id=%d", timing, route, id)
	}
}
