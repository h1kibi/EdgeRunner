package server

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// steerFixture registers a live work for one intent so SteerWorkFrom accepts the
// message (it refuses to queue for a non-running work).
func steerFixture(t *testing.T) (*Server, *RunMonitor, *Task, *db.Node, func()) {
	t.Helper()
	m, task, intent := testWatchdogTask(t)
	s := newAdmissionTestServer(m, nil)
	monitor := NewRunMonitor(nil, nil)
	s.engine.SetRunMonitor(monitor)
	runID := "run-steer"
	monitor.Register(task.ID, intent.ID, runID, "work#1")
	_, cancel := context.WithCancelCause(context.Background())
	s.engine.registerWorkRun(intent.ID, runID, cancel)
	cleanup := func() {
		_, complete := s.engine.detachWork(intent.ID)
		complete(nil)
	}
	return s, monitor, task, intent, cleanup
}

// A watchdog pressure prompt must not block pure write-back tools: blocking
// record_fact/market writes cancels exactly the response the pressure asked for.
func TestDrainSteerForToolExemptsWriteBack(t *testing.T) {
	s, monitor, task, intent, cleanup := steerFixture(t)
	defer cleanup()
	if err := s.engine.SteerWorkFrom(intent.ID, "watchdog", defaultWatchdogPressurePrompt); err != nil {
		t.Fatal(err)
	}
	monitor.SetPressureSent("run-steer")

	for _, tool := range []string{"record_fact", "insert_assets", "report_finding", "TodoWrite"} {
		if _, ok := s.engine.drainSteerForTool(intent.ID, tool); ok {
			t.Fatalf("%s was blocked by a watchdog pressure prompt", tool)
		}
	}
	// Still queued: the next probe call must receive it.
	msg, ok := s.engine.drainSteerForTool(intent.ID, "Bash")
	if !ok || msg.Source != "watchdog" || msg.Text != defaultWatchdogPressurePrompt {
		t.Fatalf("probe call did not receive the pressure prompt: %+v ok=%v", msg, ok)
	}
	// Drained once only.
	if _, ok := s.engine.drainSteer(intent.ID); ok {
		t.Fatal("pressure prompt was delivered twice")
	}
	_ = task
}

// Steer grading depends on both the message source and the tool about to run:
// watchdog pressure defers past fast local file tools, pure write-back tools are
// exempt for every source, and planner/mainagent course changes always block.
func TestSteerGradingBySourceAndTool(t *testing.T) {
	const sent = "stop the brute force, pivot now"
	cases := []struct {
		name        string
		source      string
		tool        string
		wantBlocked bool
	}{
		{"watchdog defers Write", "watchdog", "Write", false},
		{"watchdog defers Edit", "watchdog", "Edit", false},
		{"watchdog defers Read", "watchdog", "Read", false},
		{"watchdog defers LS", "watchdog", "LS", false},
		{"watchdog blocks Bash", "watchdog", "Bash", true},
		{"watchdog blocks http_request", "watchdog", "http_request", true},
		{"planner blocks Write", "planner", "Write", true},
		{"planner blocks Edit", "planner", "Edit", true},
		{"planner blocks Read", "planner", "Read", true},
		{"planner blocks LS", "planner", "LS", true},
		{"planner blocks Bash", "planner", "Bash", true},
		{"mainagent blocks Write", "mainagent", "Write", true},
		{"mainagent blocks Edit", "mainagent", "Edit", true},
		{"mainagent blocks Read", "mainagent", "Read", true},
		{"mainagent blocks LS", "mainagent", "LS", true},
		{"mainagent blocks Bash", "mainagent", "Bash", true},
		{"planner defers record_fact", "planner", "record_fact", false},
		{"planner defers insert_assets", "planner", "insert_assets", false},
		{"planner defers report_finding", "planner", "report_finding", false},
		{"planner defers TodoWrite", "planner", "TodoWrite", false},
		{"mainagent defers record_fact", "mainagent", "record_fact", false},
		{"mainagent defers insert_assets", "mainagent", "insert_assets", false},
		{"mainagent defers report_finding", "mainagent", "report_finding", false},
		{"mainagent defers TodoWrite", "mainagent", "TodoWrite", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, monitor, _, intent, cleanup := steerFixture(t)
			defer cleanup()
			if tc.source == "watchdog" {
				monitor.SetPressureSent("run-steer")
			}
			if err := s.engine.SteerWorkFrom(intent.ID, tc.source, sent); err != nil {
				t.Fatal(err)
			}
			msg, blocked := s.engine.drainSteerForTool(intent.ID, tc.tool)
			if blocked {
				if !tc.wantBlocked {
					t.Fatalf("%s + %s was blocked, want pass-through", tc.source, tc.tool)
				}
				if msg.Source != tc.source || msg.Text != sent {
					t.Fatalf("blocked message = %+v, want source=%s text=%q", msg, tc.source, sent)
				}
				if got := s.engine.drainSteerTurn(intent.ID); len(got) != 0 {
					t.Fatalf("blocked message stayed queued: %v", got)
				}
				return
			}
			if tc.wantBlocked {
				t.Fatalf("%s + %s passed through, want blocked", tc.source, tc.tool)
			}
			got := s.engine.drainSteerTurn(intent.ID)
			want := steerPrefix(tc.source) + sent + steerTurnSuffix(tc.source)
			if len(got) != 1 || got[0] != want {
				t.Fatalf("turn drain = %v, want [%q]", got, want)
			}
			if again := s.engine.drainSteerTurn(intent.ID); len(again) != 0 {
				t.Fatalf("turn drain delivered the message twice: %v", again)
			}
		})
	}
}

// The host injects the turn-boundary drain through the harness interface.
var _ harness.TurnMessageDrainer = steerHooks{}

// If a high-value write-back already reset the run's cycle (PressureSent cleared),
// the stale watchdog nag is dropped instead of nagging a run that complied.
func TestDrainSteerForToolDropsSatisfiedPressure(t *testing.T) {
	s, monitor, _, intent, cleanup := steerFixture(t)
	defer cleanup()
	if err := s.engine.SteerWorkFrom(intent.ID, "watchdog", defaultWatchdogPressurePrompt); err != nil {
		t.Fatal(err)
	}
	runID := monitor.LookupRun("run-steer").RunID
	monitor.SetPressureSent(runID)
	// Simulate the compliance path: a high-value write drives a cycle reset, which
	// clears PressureSent (resetCycleLocked sets it false).
	monitor.Observe(runID, db.Activity{Kind: "tool_use", Tool: "record_fact",
		Detail: `{"fact_type":"claim","progress_event":"validated_weakness"}`})
	monitor.Observe(runID, db.Activity{Kind: "tool_result", Tool: "record_fact", Detail: `{"id":1}`})
	if snap := monitor.LookupRun(runID); snap.PressureSent {
		t.Fatal("fixture: cycle reset did not clear PressureSent")
	}
	if _, ok := s.engine.drainSteerForTool(intent.ID, "record_fact"); ok {
		t.Fatal("satisfied pressure prompt blocked a write-back call")
	}
	if _, ok := s.engine.drainSteer(intent.ID); ok {
		t.Fatal("satisfied pressure prompt survived for the next probe call")
	}
}

// Fast Path: normalized polling repeats with no slow-path verdict terminate a pure
// autonomous run at the boundary instead of granting another green cycle.
func TestPollingRepeatsTerminateAtCycleBoundary(t *testing.T) {
	cases := []struct {
		name          string
		human         bool
		wantAction    cycleAction
		wantRequestNo string
	}{
		{"autonomous route terminates", false, cycleActionTerminate, ""},
		{"human route asks instead", true, cycleActionRequest, db.WatchdogRequestAsk},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, task, intent := testWatchdogTask(t)
			now := time.Now()
			s := newAdmissionTestServer(m, nil)
			s.watchdog = newWatchdogRuntime(s, func() time.Time { return now })
			monitor := s.watchdog.monitor
			s.engine.SetRunMonitor(monitor)
			runID := "run-poll"
			monitor.Register(task.ID, intent.ID, runID, "work#1")
			monitor.SetEffort(runID, db.EffortStandard, 1, tc.human)
			_, cancel := context.WithCancelCause(context.Background())
			s.engine.registerWorkRun(intent.ID, runID, cancel)
			defer func() {
				_, complete := s.engine.detachWork(intent.ID)
				complete(nil)
			}()
			// Two normalized waits with different durations: still a stall.
			monitor.Observe(runID, db.Activity{Kind: "tool_use", Tool: "Bash", Detail: "sleep 30"})
			monitor.Observe(runID, db.Activity{Kind: "tool_use", Tool: "Bash", Detail: "sleep 600"})
			snap := monitor.LookupRun(runID)
			if snap.PollingRepeats < 2 {
				t.Fatalf("polling repeats=%d, fixture not detected", snap.PollingRepeats)
			}
			cycleStart := snap.CycleStart
			// The guard lives in processCycle. A terminated run must not be granted a
			// new cycle; a human route must instead get an ask card and keep running.
			s.watchdog.fast.processCycle(context.Background(), task, *snap, s.watchdogConfig())
			card, err := m.pg.LatestWatchdogAsk(context.Background(), runID, snap.CycleNo)
			if err != nil {
				t.Fatal(err)
			}
			if tc.human {
				if card == nil || card.Kind != db.WatchdogRequestAsk {
					t.Fatalf("human route did not get an ask card: %+v", card)
				}
				if after := monitor.LookupRun(runID); after == nil || after.State != db.WorkerRunStateRunning {
					t.Fatalf("human route run was stopped: %+v", after)
				}
				return
			}
			if card != nil && card.Kind == db.WatchdogRequestAsk {
				t.Fatalf("autonomous polling stall produced an ask card instead of terminating: %+v", card)
			}
			// Termination is dispatched on its own goroutine (the fixture has no live
			// SDK run to settle), so assert the two durable facts: no new cycle was
			// granted and no ask card was created. The terminate decision itself is
			// covered purely by TestPollingStallSignal.
			if after := monitor.LookupRun(runID); after != nil && after.CycleNo != snap.CycleNo &&
				!after.CycleStart.Equal(cycleStart) {
				t.Fatalf("polling stall was granted a new cycle: %+v", after)
			}
		})
	}
}

// normalizePollingAction must fold duration variants onto one signature and leave
// real work alone.
func TestNormalizePollingAction(t *testing.T) {
	cases := []struct {
		tool, detail, want string
	}{
		{"Bash", "sleep 30", "sleep"},
		{"Bash", "sleep 600", "sleep"},
		{"Bash", "sleep 5 && curl -s http://x", "sleep"},
		{"Bash", "Start-Sleep -Seconds 45", "sleep"},
		{"sleep", "{}", "sleep"},
		{"Bash", "cat slot_poll.log", "slot-wait"},
		{"Bash", "tail -f worker.log", "log-tail"},
		{"Bash", "curl -s http://target/", ""},
		{"Read", "sleep 3", ""},
		{"Bash", "", ""},
		// Real tool_use input is raw JSON, not bare shell text: the gate must read
		// the "command" field or every prefix check silently fails.
		{"Bash", `{"command":"sleep 300"}`, "sleep"},
		{"Bash", `{"command":"sleep 300; tail -n 5 app.log"}`, "sleep"},
		{"Bash", `{"command":"Start-Sleep -Seconds 60"}`, "sleep"},
		{"Bash", `{"command":"cat slot_poll.log"}`, "slot-wait"},
		{"Bash", `{"command":"tail -n 5 app.log"}`, "log-tail"},
		{"Bash", `{"command":"curl -s http://target/api"}`, ""},
		{"Bash", `{"command":"","timeout":3000}`, ""},
		{"sleep", `{"seconds":30}`, "sleep"},
	}
	for _, tc := range cases {
		if got := normalizePollingAction(tc.tool, tc.detail); got != tc.want {
			t.Fatalf("normalizePollingAction(%q,%q)=%q want %q", tc.tool, tc.detail, got, tc.want)
		}
	}
}

// pollingStallSignal is the pure gate extracted from processCycle: repeats at a
// boundary with no other verdict terminate an autonomous run and ask on a human
// route; a slow-path verdict for the same cycle always wins.
func TestPollingStallSignal(t *testing.T) {
	base := RunSnapshot{CycleNo: 2, PollingRepeats: 3}
	if got := pollingStallSignal(base, cycleSignalNone); got != cycleSignalTerminate {
		t.Fatalf("autonomous stall signal=%q want terminate", got)
	}
	human := base
	human.HumanInvolved = true
	if got := pollingStallSignal(human, cycleSignalNone); got != cycleSignalAsk {
		t.Fatalf("human stall signal=%q want ask", got)
	}
	judged := base
	judged.SlowPathCycle = judged.CycleNo
	if got := pollingStallSignal(judged, cycleSignalNone); got != cycleSignalNone {
		t.Fatal("a slow-path verdict for this cycle must win over the polling gate")
	}
	quiet := base
	quiet.PollingRepeats = 1
	if got := pollingStallSignal(quiet, cycleSignalNone); got != cycleSignalNone {
		t.Fatal("a single wait is not a stall")
	}
	if got := pollingStallSignal(base, cycleSignalGreen); got != cycleSignalGreen {
		t.Fatal("an existing signal must not be overridden")
	}
}

// The #14648 pattern: the worker loops on {"command":"sleep 300; tail ..."}. Raw
// JSON tool_use input must still normalize to the same polling signature.
func TestPollingRepeatsDetectsJSONSleepCommands(t *testing.T) {
	monitor := NewRunMonitor(nil, nil)
	monitor.Register("t1", 7, "run-json", "work#1")
	for _, cmd := range []string{
		`{"command":"sleep 300; tail -n 5 app.log"}`,
		`{"command":"sleep 600; tail -n 5 app.log"}`,
	} {
		monitor.Observe("run-json", db.Activity{Kind: "tool_use", Tool: "Bash", Detail: cmd})
	}
	snap := monitor.LookupRun("run-json")
	if snap.PollingRepeats < 2 {
		t.Fatalf("JSON sleep commands were not detected: polling_repeats=%d", snap.PollingRepeats)
	}
	// Past C0 the gate is the sole verdict (no slow-path result for this cycle).
	judged := *snap
	judged.CycleNo, judged.SlowPathCycle = 2, 1
	if got := pollingStallSignal(judged, cycleSignalNone); got != cycleSignalTerminate {
		t.Fatalf("stall signal=%q want terminate", got)
	}
}

// A real tool call between waits breaks the polling run: alternating sleep/curl
// must not be reported as a continuous stall.
func TestPollingRepeatsResetByRealWork(t *testing.T) {
	monitor := NewRunMonitor(nil, nil)
	monitor.Register("t1", 7, "run-x", "work#1")
	monitor.Observe("run-x", db.Activity{Kind: "tool_use", Tool: "Bash", Detail: "sleep 10"})
	monitor.Observe("run-x", db.Activity{Kind: "tool_use", Tool: "Bash", Detail: "sleep 20"})
	if got := monitor.LookupRun("run-x").PollingRepeats; got < 2 {
		t.Fatalf("polling repeats=%d want >=2", got)
	}
	monitor.Observe("run-x", db.Activity{Kind: "tool_use", Tool: "Bash", Detail: "curl -s http://target/api"})
	if got := monitor.LookupRun("run-x").PollingRepeats; got != 0 {
		t.Fatalf("real work did not reset polling repeats: %d", got)
	}
	monitor.Observe("run-x", db.Activity{Kind: "tool_use", Tool: "Bash", Detail: "slot_watch --wait"})
	if got := monitor.LookupRun("run-x").PollingRepeats; got != 1 {
		t.Fatalf("polling repeats after reset=%d want 1", got)
	}
}

// 人工路线最高优先级：周期边界本要终止时，human_involved 的 run 必须转为
// ask_user 卡片，run 继续存活；纯自治 run 则不产生卡片（走 terminate）。
func TestHumanInvolvedRouteConvertedToAsk(t *testing.T) {
	cases := []struct {
		name        string
		human       bool
		wantRunning bool
	}{
		{"autonomous terminates", false, false},
		{"human route asks and keeps running", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, task, intent := testWatchdogTask(t)
			now := time.Now()
			s := newAdmissionTestServer(m, nil)
			s.watchdog = newWatchdogRuntime(s, func() time.Time { return now })
			monitor := s.watchdog.monitor
			s.engine.SetRunMonitor(monitor)
			runID := "run-human"
			monitor.Register(task.ID, intent.ID, runID, "work#1")
			monitor.SetEffort(runID, db.EffortStandard, 1, tc.human)
			_, cancel := context.WithCancelCause(context.Background())
			s.engine.registerWorkRun(intent.ID, runID, cancel)
			defer func() {
				_, complete := s.engine.detachWork(intent.ID)
				complete(nil)
			}()
			// No slow-path verdict and no signal: the cycle table's default is terminate.
			snap := monitor.LookupRun(runID)
			s.watchdog.fast.processCycle(context.Background(), task, *snap, s.watchdogConfig())
			card, err := m.pg.LatestWatchdogAsk(context.Background(), runID, snap.CycleNo)
			if err != nil {
				t.Fatal(err)
			}
			if tc.human {
				if card == nil || card.Kind != db.WatchdogRequestAsk {
					t.Fatalf("human route did not get a decision card: %+v", card)
				}
				if after := monitor.LookupRun(runID); after == nil || after.State != db.WorkerRunStateRunning {
					t.Fatalf("human route run was silently killed: %+v", after)
				}
				return
			}
			if card != nil {
				t.Fatalf("autonomous termination produced a card instead of terminating: %+v", card)
			}
		})
	}
}

// 人工路线豁免【只针对自治止损】：用户在卡片上显式点 "stop" 时，人工意志就是
// 停止——必须照常终止，不能被 human_involved 覆盖回"再要一张卡"（否则永远停不下来）。
func TestHumanInvolvedRouteHonorsExplicitStop(t *testing.T) {
	m, task, intent := testWatchdogTask(t)
	now := time.Now()
	s := newAdmissionTestServer(m, nil)
	s.watchdog = newWatchdogRuntime(s, func() time.Time { return now })
	monitor := s.watchdog.monitor
	s.engine.SetRunMonitor(monitor)
	runID := "run-human-stop"
	monitor.Register(task.ID, intent.ID, runID, "work#1")
	monitor.SetEffort(runID, db.EffortStandard, 1, true) // 人工路线
	_, cancel := context.WithCancelCause(context.Background())
	s.engine.registerWorkRun(intent.ID, runID, cancel)
	defer func() {
		_, complete := s.engine.detachWork(intent.ID)
		complete(nil)
	}()

	// The card is answered "stop"; processCycle must apply the stop, not re-ask.
	card, created, err := m.pg.CreateWatchdogAsk(context.Background(), &db.WatchdogRequest{
		TaskID: task.ID, IntentID: &intent.ID, RunID: runID, CycleNo: 0,
		Kind: db.WatchdogRequestAsk, Question: "是否继续？",
		Options: []byte(`["continue","stop"]`),
	})
	if err != nil || !created || card == nil {
		t.Fatalf("fixture ask: card=%+v created=%v err=%v", card, created, err)
	}
	if _, err := m.pg.AnswerWatchdogRequest(context.Background(), card.ID, "stop", "人工明确拒绝"); err != nil {
		t.Fatal(err)
	}
	monitor.SetDecisionState(runID, db.WatchdogDecisionAnswered)

	snap := monitor.LookupRun(runID)
	s.watchdog.fast.processCycle(context.Background(), task, *snap, s.watchdogConfig())

	// An explicit stop must terminate, not re-ask. The answered card (status
	// "answered", answer "stop") proves the cycle processor consumed the user's
	// decision instead of overriding it back into another request card. The intent
	// itself stays untouched here because this fixture registers no live SDK run to
	// settle — the terminate dispatch is exercised end-to-end by
	// TestWatchdogProcessCycleTerminateDoesNotBlockTick.
	latest, err := m.pg.LatestWatchdogAsk(context.Background(), runID, snap.CycleNo)
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || latest.Status != db.WatchdogRequestAnswered || latest.Answer != "stop" {
		t.Fatalf("explicit stop was not consumed as a stop: %+v", latest)
	}
	// No second card at all: the buggy override would have asked the same question
	// again (a fresh open row at the same run), leaving the operator unable to stop.
	var cards int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM watchdog_requests WHERE run_id=$1 AND kind='watchdog_ask'`,
		runID).Scan(&cards); err != nil {
		t.Fatal(err)
	}
	if cards != 1 {
		t.Fatalf("explicit stop produced %d decision cards, want exactly the answered one", cards)
	}
}

// steerE2EModel records each request and replays preset turns.
type steerE2EModel struct {
	turns    [][]llm.StreamEvent
	calls    int
	requests [][]llm.Message
}

func (m *steerE2EModel) call(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	m.requests = append(m.requests, append([]llm.Message(nil), req.Messages...))
	var evs []llm.StreamEvent
	if m.calls < len(m.turns) {
		evs = m.turns[m.calls]
	}
	m.calls++
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range evs {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

type steerE2ECall struct {
	id    string
	name  string
	input string
}

func steerE2EToolTurn(calls ...steerE2ECall) []llm.StreamEvent {
	var evs []llm.StreamEvent
	for _, c := range calls {
		evs = append(evs,
			llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: c.id, ToolName: c.name},
			llm.StreamEvent{Type: llm.SEToolInputJSON, Text: c.input},
		)
	}
	return append(evs,
		llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		llm.StreamEvent{Type: llm.SEMessageStop},
	)
}

func steerE2ETextTurn(text string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: text},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	}
}

func steerE2ETool(name string, ran *atomic.Bool, output string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:   name,
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			ran.Store(true)
			return tool.Result{Content: []llm.ContentBlock{llm.TextBlock(output)}}, nil
		},
	})
}

// steerE2EHooks wires the real steerHooks to a real Engine queue holding one
// watchdog pressure prompt, mirroring the worker execution path.
func steerE2EHooks() (*Engine, steerHooks) {
	const intentID = int64(1)
	e := &Engine{steerBox: map[int64][]steerMessage{
		intentID: {{Text: defaultWatchdogPressurePrompt, Source: "watchdog"}},
	}}
	return e, steerHooks{
		drain:     func(toolName string) (steerMessage, bool) { return e.drainSteerForTool(intentID, toolName) },
		drainPeer: func() []steerMessage { return e.drainPeer(intentID, peerMaxBatch) },
		drainTurn: func() []string { return e.drainSteerTurn(intentID) },
		nudges:    &atomic.Int64{},
		limit:     defaultEmptyTurnNudges,
		label:     "steer-e2e",
	}
}

func runSteerE2EQuery(t *testing.T, hooks harness.HookRunner, tools []tool.CoreTool, model *steerE2EModel) *harness.Terminal {
	t.Helper()
	in := harness.QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(tools...),
		PermissionMode: permission.ModeBypass,
		Hooks:          hooks,
	}
	var term *harness.Terminal
	for ev, err := range harness.Query(context.Background(), in, harness.QueryDeps{CallModel: model.call}) {
		if err != nil {
			t.Fatalf("event err: %v", err)
		}
		if ev.Kind == harness.KindResult {
			term = ev.Terminal
		}
	}
	if term == nil {
		t.Fatal("no terminal event")
	}
	return term
}

func steerE2EToolResult(t *testing.T, msgs []llm.Message, id string) (int, llm.ContentBlock) {
	t.Helper()
	for i, msg := range msgs {
		for _, b := range msg.Content {
			if b.Type == llm.BlockToolResult && b.ToolUseID == id {
				return i, b
			}
		}
	}
	t.Fatalf("tool_result %s not found in %+v", id, msgs)
	return -1, llm.ContentBlock{}
}

// TestSteerHooksHarnessEndToEnd drives the real harness loop with the real
// steerHooks: a watchdog pressure prompt defers past Write, lets the write land,
// and is injected right after the tool_result at the turn boundary.
func TestSteerHooksHarnessEndToEnd(t *testing.T) {
	t.Run("watchdog defers Write and injects at turn boundary", func(t *testing.T) {
		_, hooks := steerE2EHooks()
		var writeRan atomic.Bool
		write := steerE2ETool("Write", &writeRan, "write-ok")
		model := &steerE2EModel{turns: [][]llm.StreamEvent{
			steerE2EToolTurn(steerE2ECall{id: "c1", name: "Write", input: `{}`}),
			steerE2ETextTurn("done"),
		}}
		term := runSteerE2EQuery(t, hooks, []tool.CoreTool{write}, model)
		if term.Reason != harness.ReasonCompleted {
			t.Fatalf("terminal=%+v", term)
		}
		if !writeRan.Load() {
			t.Fatal("Write was blocked instead of executing")
		}
		if len(model.requests) < 2 {
			t.Fatalf("requests=%d, want a second turn carrying the reminder", len(model.requests))
		}
		second := model.requests[1]
		idx, result := steerE2EToolResult(t, second, "c1")
		if result.Content[0].Text != "write-ok" {
			t.Fatalf("Write result = %q, want write-ok", result.Content[0].Text)
		}
		if idx+1 >= len(second) {
			t.Fatalf("no reminder after the Write tool_result: %+v", second)
		}
		reminder := second[idx+1].Text()
		if !strings.Contains(reminder, "【Watchdog 产出提示】") || !strings.Contains(reminder, "上一轮工具已执行完毕") {
			t.Fatalf("turn-boundary reminder = %q", reminder)
		}
	})

	t.Run("batch keeps Write and blocks Bash without a second injection", func(t *testing.T) {
		_, hooks := steerE2EHooks()
		var writeRan, bashRan atomic.Bool
		write := steerE2ETool("Write", &writeRan, "write-ok")
		bash := steerE2ETool("Bash", &bashRan, "bash-ran")
		model := &steerE2EModel{turns: [][]llm.StreamEvent{
			steerE2EToolTurn(
				steerE2ECall{id: "c1", name: "Write", input: `{}`},
				steerE2ECall{id: "c2", name: "Bash", input: `{}`},
			),
			steerE2ETextTurn("done"),
		}}
		term := runSteerE2EQuery(t, hooks, []tool.CoreTool{write, bash}, model)
		if term.Reason != harness.ReasonCompleted {
			t.Fatalf("terminal=%+v", term)
		}
		if !writeRan.Load() {
			t.Fatal("Write was blocked in the same batch as a slow tool")
		}
		if bashRan.Load() {
			t.Fatal("Bash ran despite the watchdog block")
		}
		second := model.requests[1]
		if _, result := steerE2EToolResult(t, second, "c1"); result.Content[0].Text != "write-ok" {
			t.Fatalf("Write result = %q, want write-ok", result.Content[0].Text)
		}
		_, blocked := steerE2EToolResult(t, second, "c2")
		text := blocked.Content[0].Text
		if !strings.Contains(text, "Blocked by hook: 【Watchdog 产出提示】") || !strings.Contains(text, "本次工具调用未执行") {
			t.Fatalf("Bash result = %q", text)
		}
		var notices int
		for _, msg := range second {
			notices += strings.Count(msg.Text(), "【Watchdog 产出提示】")
			for _, b := range msg.Content {
				notices += strings.Count(b.Text, "【Watchdog 产出提示】")
				for _, inner := range b.Content {
					notices += strings.Count(inner.Text, "【Watchdog 产出提示】")
				}
			}
			if strings.Contains(msg.Text(), "上一轮工具已执行完毕") {
				t.Fatalf("duplicate turn-boundary reminder: %q", msg.Text())
			}
		}
		if notices != 1 {
			t.Fatalf("watchdog prompt appeared %d times, want once inside the blocked result", notices)
		}
	})
}
