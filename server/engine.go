package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries      = 2               // model_error 收场后额外重试的次数
	modelErrorRetryBackoff = 3 * time.Second // 每次重试前的退避
	workControlWaitTimeout = 30 * time.Second
)

// watchdogSettlementWait bounds the wrap-up phase the Watchdog asks for before
// it falls back to a hard cancel. The SDK settlement itself is also bounded by
// its own turn budget; this is the wall-clock backstop. Variable so tests can
// drive the timeout without sleeping a minute.
var watchdogSettlementWait = 60 * time.Second

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc      *Broadcaster // live activity pub/sub (SSE)
	monitor *RunMonitor  // per-intent live phases/cycles (nil in lightweight tests)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// Peer request registry (worker-to-worker resource coordination). In-memory
	// only; the activity stream is the audit trail. now is injectable for tests.
	now          func() time.Time
	peerMu       sync.Mutex
	peerRequests map[string]*peerRequest
	peerByIntent map[int64]map[string]struct{}
	peerLastAsk  map[int64]map[int64]time.Time
	peerLastArb  map[int64]map[int64]time.Time
	arbitrate    func(PeerArbitration) error
	arbitrating  map[string]bool

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]steerMessage

	// costCap caches each task's cumulative equivalent cost, so the claim gate does
	// not query the metering ledger on every 800ms poll.
	costCap sync.Map // taskID -> costCapEntry

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// 任务级超时(见 docs/任务级超时与收尾设计.md):
	settling     sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline     sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	stamped      sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool
}

type taskRuntime struct {
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	workerCount int // captured at Run; runtimeMu protects this field
}

type workExecution struct {
	cancel     context.CancelCauseFunc
	done       chan error
	action     string // user action: pause | cancel | watchdog
	runID      string // stable run identity; a stale Watchdog action must not hit a newer run
	taskID     string // owning task; peer requests must stay inside one task
	workerName string // display/audit only; peer routing uses intent ids
	// settle asks the SDK loop for this run to enter its configured wrap-up
	// phase. nil in lightweight tests and non-Worker runs.
	settle func(reason string) bool
	// watchdogReason/State are set before a settlement request so runIntent can
	// settle the intent even though the run context was never cancelled.
	watchdogReason string
	watchdogState  string
	// humanStop marks an operator's explicit "stop" behind this termination. The
	// settlement path needs it: a run that also reported need_human must still be
	// stopped (that IS the human's will), not parked as resumable.
	humanStop bool
	// settling is set once runIntent has entered its terminal commit. A
	// termination request that arrives after that point is refused under workMu
	// instead of installing a cancellation the commit will never observe; without
	// the flag the request claimed the run and then waited for a result that the
	// normal settlement branch never wrote.
	settling bool
	// watchdogResult is filled by runIntent before it signals done, so the caller
	// that asked for termination can return the settled state and write counts.
	watchdogResult *TerminationResult
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// PauseExecution stops new planning rounds and cancels the in-flight run without
// reclaiming task runtime resources. Emergency stop uses it so the latch and the
// cancellation take effect before the cleanup inventory is read, while live
// pivot sessions remain observable for that inventory.
func (e *Engine) PauseExecution(taskID string, cause error) {
	e.paused.Store(taskID, true)
	if e.monitor != nil {
		e.monitor.PauseTask(taskID)
	}
	e.cancelExec(taskID, cause)
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	if e.monitor != nil {
		e.monitor.PauseTask(taskID)
	}
	e.cancelExec(taskID, cause)
	if e.m != nil {
		if t, ok := e.m.Task(taskID); ok && t != nil {
			t.SuspendRuntime(e.m.listeners)
		}
	}
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	if e.monitor != nil {
		e.monitor.SettlingTask(taskID)
	}
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	// Reclaim task-scoped background process handles before the caller renames
	// and removes data/tasks/<id>: a live child's open working directory makes
	// that rename fail on Windows.
	if e.m != nil {
		if t, ok := e.m.Task(taskID); ok && t != nil {
			t.ShutdownRuntime(e.m.listeners)
		}
	}
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

// setTaskWorkerCount records the worker-loop count captured by Run. The planner
// cap uses this snapshot rather than the global setting, so changing workers does
// not resize a running task's frontier. TaskWorkerCount applies the task's live
// ProgramProfile limit on top of this count.
func (e *Engine) setTaskWorkerCount(taskID string, count int) {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if rt := e.runtimes[taskID]; rt != nil {
		rt.workerCount = count
	}
}

// TaskWorkerCount returns the effective worker-loop count for a running task,
// after the task's current ProgramProfile max_concurrency. Zero means the task
// has not started yet. The profile is read live so a policy edit both lowers and
// raises the effective concurrency without restarting the task.
func (e *Engine) TaskWorkerCount(taskID string) int {
	e.runtimeMu.Lock()
	count := 0
	if rt := e.runtimes[taskID]; rt != nil {
		count = rt.workerCount
	}
	e.runtimeMu.Unlock()
	if count <= 0 || e.m == nil {
		return count
	}
	t, ok := e.m.Task(taskID)
	if !ok || t == nil {
		return count
	}
	snap := t.lifecycleSnapshot()
	if limit := db.ProgramWorkerLimit(snap.ProgramProfile, count); limit < count {
		return limit
	}
	return count
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}
	if e.m != nil {
		if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id > 0 {
			e.m.releaseTaskMutationLeases(id)
		}
		if t, ok := e.m.Task(taskID); ok && t != nil {
			t.ShutdownRuntime(e.m.listeners)
		}
	}
	if e.monitor != nil {
		e.monitor.FinishTask(taskID, db.WorkerRunStateAbandoned)
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	// The task's pooled MCP clients (a browser, its cookies, its npx tree) belong
	// to the task; drop them now instead of waiting out the pool's idle timeout.
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id != 0 {
		mcpPoolInstance().CloseTaskSession(id)
	}

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	if !isTerminalStatus(t.lifecycleSnapshot().Status) {
		t.AcquireWakeLock()
	}
	if e.monitor != nil {
		e.monitor.ResumeTask(t.ID)
	}
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	e := &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]steerMessage{},
		now:          time.Now,
		peerRequests: map[string]*peerRequest{},
		peerByIntent: map[int64]map[string]struct{}{},
		peerLastAsk:  map[int64]map[int64]time.Time{},
		peerLastArb:  map[int64]map[int64]time.Time{},
		arbitrating:  map[string]bool{},
		runtimes:     map[string]*taskRuntime{}}
	if m != nil {
		m.SetPivotDegradedHandler(e.handlePivotDegraded)
	}
	return e
}

// SetRunMonitor installs the per-intent run monitor. Called once at server
// construction, before any task loop starts; lightweight tests may leave it nil.
func (e *Engine) SetRunMonitor(m *RunMonitor) { e.monitor = m }

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.registerWorkRun(intentID, "", cancel)
}

// registerWorkRun is registerWork with the run identity Watchdog uses to reject
// a stale termination aimed at an earlier run of the same intent.
func (e *Engine) registerWorkRun(intentID int64, runID string, cancel context.CancelCauseFunc) {
	e.registerWorkRunFull(intentID, runID, "", "", cancel, nil)
}

// registerWorkRunFull is the production registration: it also records the
// owning task (peer routing) and the SDK settlement hook (Watchdog termination).
func (e *Engine) registerWorkRunFull(intentID int64, runID, taskID, workerName string, cancel context.CancelCauseFunc, settle func(string) bool) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{
		cancel: cancel, done: make(chan error, 1), runID: runID,
		taskID: taskID, workerName: workerName, settle: settle,
	}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	runID := ""
	if run != nil {
		runID = run.runID
	}
	// Unfinished peer requests must not outlive either side. This is idempotent
	// with the RunMonitor finish hook; whichever runs first closes them.
	e.ExpirePeerRequestsForIntent(intentID, runID, "work_finished")
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	if run.settling {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 已进入终态提交，%s 操作不再生效", errWorkControlConflict, intentID, action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	changed, err := store.CompareAndSetIntentState(intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	return e.SteerWorkFrom(intentID, "planner", msg)
}

// steerMessage carries who injected a course-correction. The source decides the
// prefix rendered before the next tool call; a Watchdog pressure prompt must not
// masquerade as a planner instruction.
type steerMessage struct {
	Text         string
	Source       string
	Kind         string
	RequestID    string
	FromIntentID int64
	ToIntentID   int64
}

func steerPrefix(source string) string {
	switch source {
	case "mainagent":
		return "【主 Agent 指令】"
	case "watchdog":
		return "【Watchdog 产出提示】"
	case "peer":
		return "【其他 Worker 的资源请求】"
	default:
		return "【规划者实时纠偏】"
	}
}

func steerSuffix(source string) string {
	switch source {
	case "mainagent":
		return "\n（这是主 Agent 对本意图的即时指令；本次工具调用未执行，请据此调整下一步。）"
	case "watchdog":
		return "\n（这是平台看护对本意图的运行提示，不改变授权范围；本次工具调用未执行，请据此调整下一步。）"
	case "peer":
		return "\n（这是其他 Worker 发来的对等请求，不改变授权范围；本次工具调用未执行，请使用 answer_request 返回应答。）"
	default:
		return "\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）"
	}
}

// steerTurnSuffix is the turn-boundary counterpart of steerSuffix: the previous
// turn's tools have already run, so the reminder must not claim they were blocked.
func steerTurnSuffix(source string) string {
	switch source {
	case "mainagent":
		return "\n（这是主 Agent 对本意图的即时指令；上一轮工具已执行完毕，请据此调整下一步。）"
	case "watchdog":
		return "\n（这是平台看护对本意图的运行提示，不改变授权范围；上一轮工具已执行完毕，请先完成阶段写回再继续探测。）"
	case "peer":
		return "\n（这是其他 Worker 发来的对等请求，不改变授权范围；上一轮工具已执行完毕，请使用 answer_request 返回应答。）"
	default:
		return "\n（这是规划者对本意图的即时指令；上一轮工具已执行完毕，请据此调整下一步。若与你当前打算冲突，以此为准。）"
	}
}

// SteerWorkFrom queues a course-correction tagged with its source (planner,
// mainagent or watchdog). The worker drains it before its next tool call.
func (e *Engine) SteerWorkFrom(intentID int64, source, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	switch source {
	case "planner", "mainagent", "watchdog", "peer":
	default:
		return fmt.Errorf("不支持的调整来源 %q", source)
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	if source == "mainagent" && e.monitor != nil && run.runID != "" {
		// The human-ownership flag must be published BEFORE workMu is released: the
		// termination admission re-reads it under this same lock, so updating it after
		// unlocking left a window where a SteerWork that "took the wheel" could still
		// be terminated as autonomous.
		//
		// Lock order: workMu → monitor.mu. termination admission takes the same order,
		// so this cannot deadlock.
		e.monitor.SetHumanInvolved(run.runID, true)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], steerMessage{Text: msg, Source: source})
	e.steerMu.Unlock()
	return nil
}

// steerExemptWriteTools are pure write-back / tidying tools. A watchdog pressure
// prompt at the queue head must NOT block them: the prompt demands exactly this
// write-back, and blocking record_fact mid-pressure historically cancelled the
// very response it asked for (274 Bash and 14 record_fact interruptions).
var steerExemptWriteTools = map[string]bool{
	"record_fact": true, "ask_operator": true, "insert_assets": true, "report_finding": true, "TodoWrite": true,
}

// steerFastLocalTools perform sub-millisecond local filesystem reads or writes
// with no network block risk. Watchdog pressure prompts let them finish saving
// already-generated artifacts and surface the reminder at the turn boundary;
// course-changing steers (planner/mainagent/peer) still block them immediately.
var steerFastLocalTools = map[string]bool{
	"Write": true, "Edit": true, "Read": true, "LS": true,
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (steerMessage, bool) {
	return e.drainSteerForTool(intentID, "")
}

// drainSteerForTool is drainSteer with the source × tool-cost exemption table.
// The queued message is LEFT IN PLACE (and the call passes through) when:
//   - the about-to-run tool is a pure write-back tool (record_fact / insert_assets
//     / report_finding / TodoWrite) for ANY source — the turn boundary or a later
//     slow tool consumes it;
//   - the message is a watchdog pressure prompt and the tool is a fast local file
//     operation (Write / Edit / Read / LS) — let the already-generated artifact
//     finish, then surface the reminder at the turn boundary.
//
// Everything else blocks: toolName=="" (the unconditional drain), slow or egress
// tools, and planner/mainagent course changes even on local file tools.
//
// Lock order: steerMu → monitor.mu (Lookup takes monitor.mu). Nothing called here
// may re-enter steerMu.
func (e *Engine) drainSteerForTool(intentID int64, toolName string) (steerMessage, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	for i := 0; i < len(q); i++ {
		msg := q[i]
		if msg.Kind != "" {
			continue // peer notices are drained separately, after system steer
		}
		// The write-back may have satisfied the pressure (cycle reset clears
		// PressureSent). Drop the stale nag and keep scanning, so a planner or
		// mainagent instruction queued behind it is not skipped.
		if msg.Source == "watchdog" && e.monitor != nil {
			if snap := e.monitor.Lookup(intentID); snap != nil && !snap.PressureSent {
				e.removeSteerLocked(intentID, q, i)
				q = e.steerBox[intentID]
				i--
				continue
			}
		}
		if toolName != "" {
			if steerExemptWriteTools[toolName] {
				return steerMessage{}, false // leave it for the turn boundary / next slow tool
			}
			if msg.Source == "watchdog" && steerFastLocalTools[toolName] {
				return steerMessage{}, false // reminder defers past the local file write
			}
		}
		e.removeSteerLocked(intentID, q, i)
		return msg, true
	}
	return steerMessage{}, false
}

// removeSteerLocked deletes index i of the intent's queue. Caller holds steerMu.
func (e *Engine) removeSteerLocked(intentID int64, q []steerMessage, i int) {
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = append(q[:i:i], q[i+1:]...)
	}
}

// drainSteerTurn empties every queued system steer for intentID at the turn
// boundary (after the previous turn's tools already ran) and then drains peer
// notices as one merged block. Messages are formatted with steerTurnSuffix so the
// model does not mistake a turn-boundary reminder for a blocked tool call.
//
// Lock order: steerMu → monitor.mu while checking the watchdog cycle; peerMu is
// only taken inside drainPeer, after steerMu has been released.
func (e *Engine) drainSteerTurn(intentID int64) []string {
	var out []string
	e.steerMu.Lock()
	q := e.steerBox[intentID]
	for i := 0; i < len(q); {
		msg := q[i]
		if msg.Kind != "" {
			i++ // peer notices are drained separately below
			continue
		}
		if msg.Source == "watchdog" && e.monitor != nil {
			if snap := e.monitor.Lookup(intentID); snap != nil && !snap.PressureSent {
				// The pressure was satisfied by a write-back; drop the stale nag.
				e.removeSteerLocked(intentID, q, i)
				q = e.steerBox[intentID]
				continue
			}
		}
		out = append(out, steerPrefix(msg.Source)+msg.Text+steerTurnSuffix(msg.Source))
		e.removeSteerLocked(intentID, q, i)
		q = e.steerBox[intentID]
	}
	e.steerMu.Unlock()

	parts := make([]string, 0, len(out)+1)
	parts = append(parts, out...)
	var peer []string
	for _, msg := range e.drainPeer(intentID, peerMaxBatch) {
		if strings.TrimSpace(msg.Text) != "" {
			peer = append(peer, msg.Text)
		}
	}
	if len(peer) > 0 {
		parts = append(parts, strings.Join(peer, "\n\n"))
	}
	if len(parts) == 0 {
		return nil
	}
	return parts
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑，见 Stop。
type steerHooks struct {
	inner harness.HookRunner
	// drain is called with the tool name about to run, so a watchdog pressure
	// prompt can defer past pure write-back tools (drainSteerForTool).
	drain func(toolName string) (steerMessage, bool)
	// drainPeer returns the batch of worker-to-worker notices waiting at this
	// tool boundary. System steer is checked first, so a planner/watchdog
	// correction always wins over peer traffic.
	drainPeer func() []steerMessage
	// drainTurn surfaces queued system steer plus peer notices at the turn
	// boundary, after the previous turn's tool results. Implements
	// harness.TurnMessageDrainer.
	drainTurn func() []string
	// nudges 是本条意图已注入的空转续跑次数，上限 limit。指针:harness 持有的是
	// steerHooks 的值拷贝，计数必须共享同一份。
	nudges *atomic.Int64
	// limit 是空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit int
	// label 形如 "worker-1 · #42"，只用于日志。
	label string
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(norma/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」:harness 自身的 stopHookActive
// 已经限死了连续空转只推一次——推完那一轮若还是空转，Stop 钩子不会再被调到，run 直接
// 收场;只有真正发生过一次工具回合，配额才刷新(norma/harness/query.go:534)。所以这个
// 闸挡的是「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const defaultEmptyTurnNudges = 2

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(norma/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.drain != nil {
		if msg, ok := h.drain(name); ok {
			return true, steerPrefix(msg.Source) + msg.Text + steerSuffix(msg.Source), nil
		}
	}
	if h.drainPeer != nil && !steerExemptWriteTools[name] {
		if msgs := h.drainPeer(); len(msgs) > 0 {
			parts := make([]string, 0, len(msgs))
			for _, m := range msgs {
				if strings.TrimSpace(m.Text) != "" {
					parts = append(parts, m.Text)
				}
			}
			if len(parts) > 0 {
				return true, strings.Join(parts, "\n\n"), nil
			}
		}
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// DrainTurnMessages implements harness.TurnMessageDrainer: host-queued steering
// and peer notices are surfaced right after tool results, without waiting for the
// next PreToolUse.
func (h steerHooks) DrainTurnMessages(_ context.Context) []string {
	if h.drainTurn == nil {
		return nil
	}
	return h.drainTurn()
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 空转回合(仅思考、无正文无工具)已达续跑上限 %d，放行收场", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 空转回合(仅思考、无正文无工具)，注入续跑指令 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/3 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	if t == nil {
		return
	}
	if snap := t.lifecycleSnapshot(); snap.EmergencyStopped {
		log.Printf("[task %s] emergency stop active; refusing to start planner/worker loops", t.ID)
		return
	}
	workers := e.m.Workers()
	// Worker goroutines are started at the global count and the task's live
	// ProgramProfile limit is enforced per claim in workerLoop. Starting every
	// loop (instead of clamping the group here) is what lets a raised
	// max_concurrency take effect without restarting the task.
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1+workers)
	e.setTaskWorkerCount(t.ID, workers)
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	if snap := t.lifecycleSnapshot(); !snap.Paused && !isTerminalStatus(snap.Status) {
		t.AcquireWakeLock()
	}
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	for i := range workers {
		name := fmt.Sprintf("work#%d", i+1)
		slot := i + 1
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name, slot) })
	}
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」时才 kick 首轮规划。带种子意图的任务:种子已
	// 是 open,或已被上面刚起的 worker 抢先 claim 成 running——两种都算「有活干」,一律跳过
	// 首轮 planner,worker 直接领种子意图开跑,跑完由 NotifyDone/心跳唤醒 planner。
	// ⚠️ 不能用 Frontier(只数 open):worker 领取(open→running)与本检查存在竞态,会误 kick。
	// 重启自动恢复时也可能只剩 running 意图,同样应跳过。
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔。db.CreateTask 已归一
// (低于 600 一律抬到 600);这里再兜一次底,防内存态异常值。
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // 下限=默认=600(10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// shouldSkipIdleHeartbeat 判断这一轮心跳规划是否只会重复读取没有变化的队列。
// 只有全部条件成立才跳过:没有待处理事件、任务处于正常运行状态、Watchdog 开启、
// 仍有未完成目标、所有 worker 槽位都在跑、前沿还有排队意图。任一查询报错都保留
// 本轮规划,因为读失败时跳过可能让任务再等一个完整心跳周期。
func (e *Engine) shouldSkipIdleHeartbeat(t *Task) bool {
	if e == nil || t == nil || t.Store == nil || e.m == nil || e.m.pg == nil {
		return false
	}
	if t.HasPendingTriggers() {
		return false
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return false
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return false
	}
	if !e.m.pg.GetBool(settingWatchdogEnabled, false) {
		return false
	}
	openGoal, err := t.Store.HasOpenGoal()
	if err != nil || !openGoal {
		return false
	}
	workerCap := e.TaskWorkerCount(t.ID)
	if workerCap <= 0 {
		workerCap = e.m.Workers()
	}
	if workerCap <= 0 {
		return false
	}
	running, err := t.Store.CountRunningIntents()
	if err != nil || running < workerCap {
		return false
	}
	openCount, err := t.Store.CountOpenIntents()
	if err != nil || openCount <= 0 {
		return false
	}
	return true
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式).
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 心跳定时器在 loop 入口臂 = 从任务 start 计时:即使是跳过首轮 planner 的 seed 任务
	// (Run 里 frontier 非空不 kick 首轮)、这里一直阻塞,心跳也会在「任务 start + interval」
	// 触发第一轮规划。之后每次唤醒(边沿/心跳)都重臂 = 距上次任意规划触发的时长。
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。src 仅用于日志区分触发来源。
	runRound := func(src string) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// 任务级超时收尾中:丢弃普通唤醒——worker 收尾写回、Resume 的 Notify 都不再
		// 触发常规规划轮;终局那一轮由协调器(settleTask)直接驱动,不走这里。
		if e.isSettling(t.ID) {
			return
		}
		// goalless（人工直投）分支：任务已无 open 目标时 planner 不跑——跑了会重判
		// met→cancelExec 杀掉用户经主 agent 直投的意图。是否结束改由 frontier 决定：
		// 还有 open/running 意图 → 保持 running、静默等待；意图已全部跑干 → 落 done。
		// 整段纯 Go、不触发任何 LLM 调用，也不打规划轮 marker。
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers() // 丢弃累积的 done/finding 触发，避免 goalless 长会话里无界增长
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// frontier 抽干且无在跑意图 → 收尾。用 Guarded 版做 CAS，避免踩到并发的
				// pause/delete/超时收尾的状态转换。
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s 收尾保存 done 状态失败: %v", t.ID, err)
				} else if won {
					totalGoals, _ := t.goalCounts()
					summary := "直投意图已执行完毕，任务结束"
					if totalGoals > 0 {
						summary = "目标已全部达成，直投意图已执行完毕，任务结束"
					}
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
				}
			}
			return // goalless 分支永不进入 planner.Plan
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("第 %d 轮规划", e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		if e.m != nil {
			ectx = agent.WithTaskRuntime(ectx, e.m.taskRuntimeFor(ectx, taskIDInt))
		}
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		e.EndLLMCall(t.ID)
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s 规划出错: %v", t.ID, err)
		case met:
			finishReason := "completed"
			if planner.ConsumeManualFinish(taskIDInt) {
				finishReason = "manual_finish"
			}
			log.Printf("[planner] task %s 判定任务结束 (%s): %s", t.ID, finishReason, reason)
			if err := e.m.SetTaskStatusWithReason(t.ID, "done", finishReason); err != nil {
				log.Printf("[planner] task %s 标记完成保存失败: %v", t.ID, err)
			}
			e.emitActivity(t, db.Activity{Worker: "scheduler", Kind: "scheduler_decision",
				Summary: "调度决策：收尾（" + finishReason + "）",
				Detail:  "planner 判定任务结束：" + firstLine(reason, 500),
			})
			e.cancelExec(t.ID, agent.AbortGoalMet)
		default:
			log.Printf("[planner] task %s 规划完成", t.ID)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker 结束 / finding / kill / resume / seed 首轮
		case <-heartbeat.C:
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			// 满载且开启 Watchdog 时,这轮没有新事件可处理,跳过空转的规划调用。
			if !e.shouldSkipIdleHeartbeat(t) {
				runRound("heartbeat")
			}
		}
		// 每次唤醒(边沿或心跳)后重臂心跳:任意规划触发都重算这段静置计时。
		resetPlannerTimer(heartbeat, interval)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string, slot int) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if e.monitor != nil {
			e.monitor.HeartbeatTask(t.ID)
		}
		if limit := e.TaskWorkerCount(t.ID); limit > 0 && slot > limit {
			// max_concurrency was lowered after this loop started. Stay alive so a
			// later raise can use the slot again, but claim nothing meanwhile.
			if sleepCtx(ctx, 500*time.Millisecond) {
				return
			}
			continue
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
		}
		if e.taskCostCapExceeded(t) {
			// The task is now paused by the cap; this loop goes idle like any other
			// paused task. Nothing already claimed is lost — those runs settle
			// normally and their intents return to the frontier.
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	hasChatMessage := message != ""
	workStarted := time.Now()
	var recordWorkOnce sync.Once
	recordWork := func() {
		recordWorkOnce.Do(func() {
			if err := t.Store.AddIntentWorkTime(intent.ID, time.Since(workStarted)); err != nil {
				log.Printf("[worker %s] task %s 意图 #%d 记录工作时长失败: %v", name, t.ID, intent.ID, err)
			}
		})
	}
	defer recordWork()
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	runID := "run-" + uuid.NewString()
	route := db.ParseIntentRoute(intent)
	emit := func(r db.Activity) {
		r.Metadata = withRunActivityMetadata(r.Metadata, runID, route.RouteID)
		e.emitActivity(t, r)
		if e.monitor != nil {
			e.monitor.Observe(runID, r)
		}
	}
	if e.monitor != nil {
		e.monitor.Register(t.ID, intent.ID, runID, name)
		e.monitor.SetRoute(runID, db.ParseIntentRoute(intent))
		// effort 决定本次 run 的自主放行周期数（probe=0 是有效值），human_involved
		// 决定周期边界是否允许静默强杀。两者都按 run 计算，不落到任何共享 Worker 字段。
		effort := db.NormalizeEffort(route.Effort)
		e.monitor.SetEffort(runID, effort, db.EffortRuntimeLimits(effort).MaxAutoCycles, humanInvolvedRoute(t.Store, intent))
		defer e.monitor.Finish(runID, db.WorkerRunStateFinished)
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWorkRunFull(intent.ID, runID, t.ID, name, workCancel, func(reason string) bool {
		return worker.RequestSettlement(intent.ID, reason)
	})
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	hooks := steerHooks{
		inner:     t.Guard.Hooks(),
		drain:     func(tool string) (steerMessage, bool) { return e.drainSteerForTool(iid, tool) },
		drainPeer: func() []steerMessage { return e.drainPeer(iid, peerMaxBatch) },
		drainTurn: func() []string { return e.drainSteerTurn(iid) },
		nudges:    &atomic.Int64{},
		limit:     e.emptyTurnNudgeLimit(),
		label:     label,
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ri := agent.RunInfoFrom(workCtx)
	ri.RunID = runID
	ri.RouteID = db.ParseIntentRoute(intent).RouteID
	ri.TaskID, ri.ExplorationID, ri.IntentID = wTaskID, t.ExpID, intent.ID
	ri.TaskProcesses = t.TaskManager()
	workCtx = agent.WithRunInfo(workCtx, ri)
	if e.m != nil {
		runtimeSvc := e.m.taskRuntimeFor(workCtx, wTaskID)
		runtimeSvc.PauseIntent = e.pauseIntentByDefense
		workCtx = agent.WithTaskRuntime(workCtx, runtimeSvc)
	}
	startActivityID, _ := t.Store.ActivityMaxID()
	if e.monitor != nil {
		e.monitor.Phase(runID, db.WorkerRunPhaseLLM, "")
	}
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	if hasChatMessage {
		reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	e.EndLLMCall(t.ID)
	// A need-human hand-off must survive the model_error retry loop below. The retry
	// re-runs Execute and OVERWRITES `wrote`, so a worker that reported need_human and
	// then hit a retryable provider error would lose the flag on its second attempt —
	// and with it the operator's only way back in. The marker is sticky per run.
	humanHandoff := wrote.HumanNeeded
	// Provider failures during the retry/backoff window are not Watchdog stalls.
	// Mark the hot-path state immediately; the final provider_error audit is still
	// emitted only after the configured retry chain is exhausted.
	if e.monitor != nil && retryableWorkerModelError(reason, err) {
		if kind := classifyProviderError(err); kind != "" {
			e.monitor.SetProviderError(runID, kind)
		}
	}
	// model_error 收场 → 把意图放回 frontier，等待退避后再由任意 worker 领取。
	// 退避期间不占用当前 worker 槽位；意图保持 open，Frontier 通过 retry_unix
	// 隐藏尚未到期的条目。重试次数写入 payload，跨进程/重启仍然生效。
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	retryAttempt := intentRetryAttempt(intent)
	if !humanHandoff && retryAttempt < maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID) {
		retryAt := time.Now().Add(retryBackoff)
		scheduled, scheduleErr := t.Store.ScheduleIntentRetry(intent.ID, retryAt, retryAttempt+1)
		if scheduleErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 安排重试失败: %v", name, t.ID, intent.ID, scheduleErr)
		} else if scheduled {
			log.Printf("[worker %s] task %s 意图 #%d model_error，%v 后重试 (%d/%d)，已释放 worker 槽位",
				name, t.ID, intent.ID, retryBackoff, retryAttempt+1, maxRetries)
			if _, completeWork := e.detachWork(intent.ID); completeWork != nil {
				completeWork(nil)
			}
			return true
		}
	}
	// The worker returned; checkpointing, candidate reconciliation and the terminal
	// state write are the fifth bucket. Mark the window before that work so it is
	// measured as settlement rather than attributed to active execution.
	if markErr := t.Store.MarkIntentSettling(intent.ID); markErr != nil {
		log.Printf("[worker %s] task %s 意图 #%d 记录收尾阶段失败: %v", name, t.ID, intent.ID, markErr)
	}
	// Restore the sticky flag for the settlement decision below.
	if humanHandoff {
		wrote.HumanNeeded = true
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	checkpointReason := string(reason)
	if workCause != nil {
		checkpointReason = workCause.Error()
	}
	if _, cpErr := e.writeRunCheckpoint(t, intent, runID, workStarted, startActivityID, checkpointReason); cpErr != nil {
		log.Printf("[worker %s] task %s 意图 #%d 写入 checkpoint 失败: %v", name, t.ID, intent.ID, cpErr)
	}
	if _, rcErr := e.reconcileFindingCandidate(t, intent, runID); rcErr != nil {
		log.Printf("[worker %s] task %s 意图 #%d 对账 finding_candidate 失败: %v", name, t.ID, intent.ID, rcErr)
	}
	// Close the settlement window first: claiming the run and reading the pending
	// termination happen in one workMu section, so a stop request either lands
	// before this point (and is honored below) or is refused as a control conflict
	// by terminateWork — never installed after the commit has chosen its branch.
	wdReason, wdState, humanStop, hasWatchdog := e.claimWorkSettlement(intent.ID, runID)
	// An explicit operator "stop" is human authority: it wins over the hand-off,
	// and the run settles as stopped with a filled-in result. Otherwise an answered
	// decision card could leave the intent paused or done while /decide answers 409.
	if hasWatchdog && humanStop {
		_, settled := e.settleWatchdogTermination(t, name, intent, runID, wdReason, wdState)
		_, completeWork := e.detachWork(intent.ID)
		if !settled {
			completeWork(fmt.Errorf("%w: 意图 %d 终止时状态已被其他路径修改", errWorkControlConflict, intent.ID))
		} else {
			completeWork(nil)
		}
		return true
	}
	// A need-human hand-off outranks an autonomous Watchdog settlement exactly as it
	// outranks every other terminal reason: a worker that parked on an MFA prompt and
	// was then terminated for idling still needs the operator, and
	// `stopped`/`exhausted` have no resume path. The hand-off is settled as paused
	// instead, keeping the termination reason in the activity.
	if wrote.HumanNeeded {
		if err := transitionIntentState(t.Store, intent.ID, "running", resolveIntentState(reason, err, wrote)); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 挂起落库失败: %v", name, t.ID, intent.ID, err)
		} else {
			if err := t.Store.UpdateIntentPayloadFields(intent.ID, map[string]any{
				"scheduler_decision": schedulerDecision("human_review", "need_human handoff", e.dependencyNow()),
			}); err != nil {
				log.Printf("[worker %s] task %s 意图 #%d 写入人工交接调度决策失败: %v", name, t.ID, intent.ID, err)
			}
			e.emitActivity(t, db.Activity{
				NodeID: &intent.ID, Worker: "scheduler", Kind: "scheduler_decision",
				Summary: fmt.Sprintf("调度决策：意图 #%d 等待人工", intent.ID),
				Detail: "Worker 已写回 need_human 事实，本次运行由 " + checkpointReason +
					" 结束；意图保留为 paused，人工在会话里接手即可继续。",
			})
		}
		_, completeWork := e.detachWork(intent.ID)
		completeWork(nil)
		return true
	}
	if wd := watchdogAbortCause(workCause); wd != nil {
		_, settled := e.settleWatchdogTermination(t, name, intent, runID, wd.Text, wd.TerminalState)
		_, completeWork := e.detachWork(intent.ID)
		if !settled {
			completeWork(fmt.Errorf("%w: 意图 %d 终止时状态已被其他路径修改", errWorkControlConflict, intent.ID))
		} else {
			completeWork(nil)
		}
		return true
	}
	// Settlement path: the context was never cancelled, the SDK consumed the
	// Watchdog request and ran its wrap-up rounds. A natural completion or any
	// pause/kill above wins over a late termination request.
	//
	// EXCEPT when the pending termination is an operator's explicit stop: the worker
	// finishing by itself (ReasonCompleted) does not cancel a human's stop, and
	// skipping the settlement here left the decision card answered while the run
	// settled as done — the API then reported 409 and the intent stayed resumable.
	if workCause == nil {
		if hasWatchdog && (reason != harness.ReasonCompleted || humanStop) {
			_, settled := e.settleWatchdogTermination(t, name, intent, runID, wdReason, wdState)
			_, completeWork := e.detachWork(intent.ID)
			if !settled {
				completeWork(fmt.Errorf("%w: 意图 %d 终止时状态已被其他路径修改", errWorkControlConflict, intent.ID))
			} else {
				completeWork(nil)
			}
			return true
		}
	}
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if isPausedByDefenseCause(workCause) {
		controlErr = pauseIntentForDefense(t.Store, intent.ID, workCause.Error())
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 目标封禁暂停保存失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		e.emitActivity(t, db.Activity{
			NodeID: &intent.ID, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("意图 #%d 因目标持续封禁已暂停，其他意图继续执行", intent.ID),
			Detail:  workCause.Error(),
		})
		e.touch(t.ID)
		return true
	}
	if isPausedByProxyCause(workCause) {
		controlErr = pauseIntentByProxy(t.Store, intent.ID)
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 跳板断连暂停保存失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		e.emitActivity(t, db.Activity{
			NodeID: &intent.ID, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("意图 #%d 因跳板通道断连已暂停，等待通道恢复后从检查点继续", intent.ID),
			Detail:  workCause.Error(),
		})
		e.touch(t.ID)
		return true
	}
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 任务暂停回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// 任务超时收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 超时收尾状态落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务超时收尾结束(exhausted)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// 任务已判完成(done via 常规路径)→ 上面 cancelExec 取消了本 run。意图结果已无意义,
	// 标 stopped(不是 blocked),别污染已完成任务的意图状态。
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务已完成而取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		recordWork()
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
		// Only the model-error terminal reason denotes a provider failure. A tool
		// error whose text happens to mention "timeout" or "status 500" belongs to
		// the target, not to the LLM chain.
		if kind := classifyProviderError(err); kind != "" && reason == harness.ReasonModelError {
			if e.monitor != nil {
				e.monitor.SetProviderError(runID, kind)
			}
			e.emitActivity(t, db.Activity{
				Worker: "system", Kind: "provider_error", IsError: true,
				Summary: fmt.Sprintf("%s：%s", providerErrorSummary(kind), firstLine(err.Error(), 200)),
				Detail:  err.Error(),
				Metadata: marshalWatchdogMetadata(watchdogAudit{
					ProviderKind: kind, State: "blocked", Phase: "llm", Reason: err.Error(),
				}),
			})
		}
	}
	// terminal分流：撞步数上限 ≠ 完成。max_turns→exhausted（规划者据此知道这个方向
	// 试过但没真正做完、需换角度，而非当成已覆盖永久跳过）；出错→blocked；正常→done。
	state := resolveIntentState(reason, err, wrote)
	switch state {
	case "paused":
		// The hand-off outranks how the run ended; resolveIntentState explains why.
		log.Printf("[worker %s] intent %d 主动挂起等待人工介入(paused)，终态原因 %s，本次写回 %s", name, intent.ID, reason, wrote)
		e.emitActivity(t, db.Activity{
			NodeID: &intent.ID, Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("意图 #%d 主动挂起：等待人工介入", intent.ID),
			Detail: "Worker 遇到只有人才能过的卡点（验证码 / MFA / SSO / 审批 / 跳板），已写回 need_human 事实并让出执行槽。" +
				"在会话里填入凭据或给出一句指令即可继续这条意图；不需要重新发起任务。本次运行结束原因：" + string(reason),
		})
	case "exhausted":
		if reason == harness.ReasonMaxTurns {
			log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
		} else {
			log.Printf("[worker %s] intent %d 运行超时(exhausted)，收尾后写回 %s", name, intent.ID, wrote)
		}
	}
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
	} else {
		if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, stateErr)
		}
	}
	log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	e.touch(t.ID)
	recordWork()
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// resolveIntentState maps how a worker run ended onto the intent's terminal state.
// Split out from runIntent so the precedence is testable without an agent harness.
//
// A need-human hand-off wins over every other ending. The worker explicitly said
// "only a person can pass this point"; how the run then stopped (turn budget, wall
// clock, a downstream error) does not change that. `paused` is the only state the
// human message endpoint accepts, so any other value would delete the resume path.
func resolveIntentState(reason harness.TerminalReason, err error, wrote agent.WriteCounts) string {
	switch {
	case wrote.HumanNeeded:
		return "paused"
	case err != nil:
		return "blocked"
	case reason == harness.ReasonMaxTurns, reason == harness.ReasonTimeout:
		return "exhausted"
	default:
		return "done"
	}
}

// humanInvolvedRoute reports whether a human owns the intent's route. Human-owned
// routes are exempt from the autonomous two-dry-run suspension and from silent
// Watchdog cycle termination (the card path is used instead). Human ownership is:
// the intent's own origin is "human", someone sent this intent a manual message,
// or a human answered "continue" on any of the route's Watchdog cards.
func humanInvolvedRoute(store *db.ExplorationStore, intent *db.Node) bool {
	if intent == nil {
		return false
	}
	if intent.Origin == "human" {
		return true
	}
	routeID := db.ParseIntentRoute(intent).RouteID
	if routeID <= 0 || store == nil {
		return false
	}
	health, err := store.RouteHealth(routeID)
	if err != nil {
		return false
	}
	return health.HumanInvolved
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker 尚未就绪")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted", "task_cost_cap":
		// task_cost_cap belongs here: the cap cancels in-flight runs exactly like a
		// pause does, so the intent must return to the frontier (and not be written
		// back as `blocked`) or raising the ceiling could never resume the work.
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// schedulerDecision records why the engine claimed or deferred an intent. It is
// planning evidence, not a timeout: a later wake can supersede it.
func schedulerDecision(choice, reason string, now time.Time) map[string]any {
	decision := map[string]any{"choice": choice, "at": now.UTC().Format(time.RFC3339)}
	if strings.TrimSpace(reason) != "" {
		decision["reason"] = reason
	}
	return decision
}

func intentRetryAttempt(n *db.Node) int {
	if n == nil {
		return 0
	}
	var payload struct {
		RetryAttempts int `json:"retry_attempts"`
	}
	_ = json.Unmarshal(n.Payload, &payload)
	return payload.RetryAttempts
}

func (e *Engine) claimNext(t *Task, name string) *db.Node {
	fr, _ := t.Store.FrontierForClaim(20)
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	for _, in := range fr {
		if len(intentDependencyGroups(in.Payload)) > 0 {
			status, err := e.evaluateIntentDependencies(taskID, in.Payload)
			if err != nil {
				log.Printf("[worker %s] 任务 %s 意图 #%d 依赖评估失败，暂不领取：%v", name, t.ID, in.ID, err)
				continue
			}
			if status.State != db.IntentDependencyReady {
				waitUntil := e.dependencyNow().Add(15 * time.Second).Unix()
				if err := t.Store.UpdateIntentPayloadFields(in.ID, map[string]any{
					"dependency_status":          status,
					"dependency_checked_at":      status.CheckedAt,
					"dependency_wait_until_unix": waitUntil,
					"scheduler_decision":         schedulerDecision("wait", status.Reason, e.dependencyNow()),
				}); err != nil {
					log.Printf("[worker %s] 任务 %s 意图 #%d 写入依赖等待失败：%v", name, t.ID, in.ID, err)
				}
				continue
			}
			if err := t.Store.UpdateIntentPayloadFields(in.ID, map[string]any{
				"dependency_status":          map[string]any{},
				"dependency_checked_at":      status.CheckedAt,
				"dependency_wait_until_unix": 0,
				"scheduler_decision":         schedulerDecision("continue", "dependencies_ready", e.dependencyNow()),
			}); err != nil {
				log.Printf("[worker %s] 任务 %s 意图 #%d 清除依赖等待失败：%v", name, t.ID, in.ID, err)
			}
		}
		if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
			if err := t.Store.UpdateIntentPayloadFields(in.ID, map[string]any{
				"scheduler_decision": schedulerDecision("continue", "frontier_claim", e.dependencyNow()),
			}); err != nil {
				log.Printf("[worker %s] 任务 %s 意图 #%d 写入调度决定失败：%v", name, t.ID, in.ID, err)
			}
			return in
		}
	}
	return nil
}

// evaluateIntentDependencies resolves the intent's declared groups against the
// task ledgers. Dependencies without a usable database are not evaluated as
// satisfied: the scheduler leaves the intent queued.
func (e *Engine) evaluateIntentDependencies(taskID int64, payload json.RawMessage) (db.IntentDependencyStatus, error) {
	if e == nil || e.m == nil || e.m.pg == nil {
		return db.IntentDependencyStatus{}, errors.New("database unavailable")
	}
	if taskID <= 0 {
		return db.IntentDependencyStatus{}, errors.New("task id unavailable")
	}
	return agent.EvaluateIntentDependencies(e.m.pg, taskID, payload, e.dependencyNow())
}

func (e *Engine) dependencyNow() time.Time {
	if e != nil && e.now != nil {
		return e.now()
	}
	return time.Now()
}

func intentDependencyGroups(payload json.RawMessage) []db.IntentDependencyGroup {
	var p struct {
		DependsOn []db.IntentDependencyGroup `json:"depends_on"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &p) != nil {
		return nil
	}
	return p.DependsOn
}
