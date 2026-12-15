package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func intentWorkerSeconds(n *db.Node) float64 {
	ms := n.WorkerMS
	if n.State == "running" && n.WorkerStartedAt != nil {
		ms += time.Since(*n.WorkerStartedAt).Milliseconds()
	}
	if ms < 0 {
		ms = 0
	}
	return float64(ms) / 1000
}

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields, worker_seconds, worker_runs} so the planner sees both the direction
// and its cost, plus LINEAGE — parents (upstream facts/intents/findings) and
// yields (facts/findings produced) — without pulling full payloads.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64, classify func(int64) string) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		route := db.ParseIntentRoute(n)
		m := map[string]any{
			"id": n.ID, "summary": p["summary"], "state": n.State,
			"origin": n.Origin, "priority": n.Priority,
			"worker_seconds": intentWorkerSeconds(n), "worker_runs": n.WorkerRuns,
			"route_id": route.RouteID, "route_kind": route.RouteKind,
			"phase": route.PathPhase, "objective": route.Objective,
			"success_condition":  route.SuccessCondition,
			"checkpoint_fact_id": route.CheckpointFactID,
		}
		if !n.CreatedAt.IsZero() {
			m["age_minutes"] = int(time.Since(n.CreatedAt).Minutes())
		}
		if route.ExpectedEvidence != nil {
			m["expected_evidence"] = route.ExpectedEvidence
		}
		if len(route.GoalIDs) > 0 {
			m["goal_ids"] = route.GoalIDs
		}
		if risk := NormalizeIntentRisk(route.Risk); risk != "" {
			m["risk"] = risk
		}
		if len(route.Tactics) > 0 {
			m["tactics"] = route.Tactics
		}
		if len(route.Dependencies) > 0 {
			groups := make([]map[string]any, 0, min(len(route.Dependencies), 8))
			for _, group := range route.Dependencies {
				if len(groups) >= 8 {
					break
				}
				refs := group.Refs
				if len(refs) > 8 {
					refs = refs[:8]
				}
				groups = append(groups, map[string]any{"id": group.ID, "mode": group.Mode, "refs": refs})
			}
			m["depends_on"] = groups
		}
		if rawDependency, ok := p["dependency_status"]; ok && rawDependency != nil {
			if encoded, err := json.Marshal(rawDependency); err == nil {
				var dependency db.IntentDependencyStatus
				if json.Unmarshal(encoded, &dependency) == nil {
					if dependency.State != "" {
						m["dependency_state"] = dependency.State
					}
					if dependency.Reason != "" {
						m["dependency_reason"] = dependency.Reason
					}
					waiting := make([]string, 0, 8)
					for _, group := range dependency.Groups {
						if group.State == db.IntentDependencySatisfied {
							continue
						}
						waiting = append(waiting, group.ID)
						if len(waiting) >= 8 {
							break
						}
					}
					if len(waiting) > 0 {
						m["waiting_on"] = waiting
					}
				}
			}
		}
		if decision, ok := p["scheduler_decision"]; ok && decision != nil {
			m["scheduler_decision"] = decision
		}
		if !route.Budget.Empty() {
			m["budget"] = route.Budget
		}
		if route.BudgetUsed != (db.RouteBudgetUsed{}) {
			m["budget_used"] = route.BudgetUsed
		}
		if remaining := routeBudgetRemaining(route.Budget, route.BudgetUsed); remaining != nil {
			m["budget_remaining"] = remaining
		}
		if wait := intentRouteWait(n, time.Now()); wait.Active() && wait.State != RouteWaitActive {
			m["wait_state"] = wait.State
			if wait.Reason != "" {
				m["wait_reason"] = wait.Reason
			}
			if wait.Until != nil {
				m["wait_until"] = wait.Until.Format(time.RFC3339)
			}
		}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		ys := yieldsOf[n.ID]
		m["yield_count"] = len(ys) // 兼容保留：总产出数（前端与旧提示词仍读它）
		// 产出分质：high_value=确认漏洞 + 高价值 ProgressEvent fact（validated_weakness/
		// credential_obtained/auth_ok/privilege_change/lateral_progress/objective_milestone/
		// finding_written）；observation=普通 observation/claim/hypothesis。
		// 几条"仍在等待"的 observation 不再能让规划者误判这条意图产出健康。
		hv, ob := splitYields(ys, classify)
		m["high_value_yields"] = hv
		m["observation_yields"] = ob
		m["effort"] = db.NormalizeEffort(route.Effort)
		if len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// yieldClassOf classifies one yield node: a confirmed finding is always high
// value; a fact is high value only when it carries a high-value ProgressEvent
// (a plain observation is "busy", not "progress").
func yieldClassOf(n *db.Node) string {
	if n == nil {
		return "observation"
	}
	if n.Kind == db.KindFinding {
		return "high"
	}
	if db.IsHighValueProgressEvent(db.ParseFactPayload(n.Payload).ProgressEvent) {
		return "high"
	}
	return "observation"
}

// splitYields partitions yield node ids into high-value vs plain-observation
// counts, classify given a node-id → class resolver. Facts carrying a high-value
// progress_event and confirmed findings count as high value; everything else is
// observation. Checkpoints are already excluded upstream (yieldsOf skips them).
func splitYields(ids []int64, classify func(int64) string) (high, obs int) {
	for _, id := range ids {
		if classify != nil && classify(id) == "high" {
			high++
		} else {
			obs++
		}
	}
	return high, obs
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	as              *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs              *db.CompanyStore // company store (optional)
	ts              *db.ExplorationStore
	worker          string
	taskID          int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	artifactRoots   []string
	// sandbox, when set, runs python_exec inside the opt-in Docker sandbox
	// instead of the host interpreter. nil keeps the existing host behavior.
	sandbox *SandboxOptions
	httpCfg HTTPRequestConfig
	// defenses is the task's process-wide protection tracker (WAF preflight,
	// pacing, block counters). nil disables the automatic preflight.
	defenses *ServiceDefenses
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// plannerOverviewBytes overrides the default planner projection byte budget.
	// Zero keeps projectPlannerOverviewMaxBytes; the server sets it from config
	// so an operator can measure and adjust it per model/task scale.
	plannerOverviewBytes int
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	// ManualFinish records that the planner explicitly wrapped the task up through
	// goal_met. It is a separate signal from per-goal proof: the goals keep the
	// states their evidence established, and the engine can tell a human-directed
	// finish apart from "every goal was proven".
	ManualFinish bool
	Reason       string
	writes       WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// retryWork, if set, reopens a blocked intent for its next run (engine callback,
	// wired by the planner). It is intentionally narrower than the UI rerun path:
	// only external failures (blocked) qualify; exhausted/stopped need a human.
	retryWork func(intentID int64) (queued bool, err error)
	// openIntentCap bounds the Planner's open frontier (2 × task worker count).
	// Zero disables the check for non-planner tool sets and tests.
	openIntentCap int
	// yieldClass classifies a yield node id as "high" (finding or high-value
	// progress_event fact) or "observation". Set by graphOverviewData from this
	// round's fact/finding windows; nil (uninitialized tool sets) = all observation.
	yieldClass func(int64) string
	// peerOps is the engine-side registry for worker-to-worker resource requests.
	// nil = the peer tools report unavailable (non-worker agents, tests).
	peerOps PeerOps
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// guardAttributions, if set, returns the task guard's failure-attribution
	// counters (ok/error/blocked/waf/rate_limited). Surfaced in graph_overview as
	// guard_attributions so the G5 observer finally informs pacing decisions.
	guardAttributions func() map[string]int
	// evidenceHealth, if set, returns the task's report-quote aggregate so the
	// planner sees whether cited evidence is missing or still unassessed.
	evidenceHealth func(taskID int64) (db.FindingEvidenceHealth, error)
	// hostToolHealth, if set, returns a compact read-only summary of host CLI
	// availability for graph_overview. Nil omits the host_tools block.
	hostToolHealth func() map[string]any
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// seenHTTPMu guards seenHTTPOrigins. It is a leaf lock: never acquire another
	// ToolSet lock while holding it, and never call into the DB under it.
	seenHTTPMu sync.Mutex
	// seenHTTPOrigins deduplicates auto-registered http_request origins within one
	// run, so several paths on the same host:port register the asset only once.
	seenHTTPOrigins map[string]bool

	// pendingCredentialRefs collects credential ids created by the current
	// record_fact batch so its result can name them without re-reading activities.
	pendingCredentialRefs []int64

	// Intranet capabilities. All are optional; every tool that consumes one must
	// refuse with a tool error when it is nil, because AllDomainTools() is callable
	// on a task-less tool set.
	pivots         *pivot.Manager
	creds          CredentialService
	footholds      FootholdStore
	ledgers        LedgerStore
	channels       ChannelStore
	progress       ProgressStore
	models         ApplicationModelStore
	businessHealth BusinessHealthStore
	engagement     TaskEngagement
	mutationLeases *MutationLeaseManager
	// requireReproduction is copied from TaskEngagement. Real engagements fail
	// closed for high/critical findings with no structured reproduction.
	requireReproduction bool
	egress              *egress.Guard
	authLimit           *egress.AuthLimiter
	rawTraffic          RawTrafficRecorder
	trafficEv           TrafficEvidenceReader
	listeners           *ListenerManager
	// budgetProgress, when wired, reports the task's elapsed and total wall-clock
	// budget in seconds. nil = budget_stage is omitted from the overview.
	budgetProgress func(context.Context) (spent, total float64)
	// autoPivotScope and pivotCloudMetadata mirror the task's egress policy for
	// requests the tools hand to the guard. Zero values keep the strict policy.
	autoPivotScope     bool
	pivotCloudMetadata bool
	// credentialAttemptLimit caps one credential × target cell for the controlled
	// authentication verifier. 0 selects the 5-attempt default.
	credentialAttemptLimit int
	// loginEgressCheck is a test seam for the HTTP login core. nil uses
	// checkEgress; production never sets it. Tests that exercise login against a
	// loopback httptest server override it instead of weakening the real guard.
	loginEgressCheck func(ctx context.Context, pivotName, host string, port int, rawURL string) error
	// authProgress deduplicates target-level auth_ok facts within one run.
	authProgress sync.Map
	// On-demand projection telemetry. The planner wakes on every graph change;
	// these counters show whether it is spending turns querying detail and what
	// the projection omitted.
	queryMu        sync.Mutex
	queryCalls     map[string]int
	queryOmissions int
	queryBytes     int64
}

func (t *ToolSet) recordQueryCall(name string) {
	if t == nil || name == "" {
		return
	}
	t.queryMu.Lock()
	if t.queryCalls == nil {
		t.queryCalls = map[string]int{}
	}
	t.queryCalls[name]++
	t.queryMu.Unlock()
}

// takeQueryStats snapshots and resets the on-demand query counters. The planner
// projection reports what happened since the previous wake, so the next window
// starts clean.
func (t *ToolSet) takeQueryStats() map[string]any {
	out := map[string]any{"calls": map[string]int{}, "omissions": 0, "bytes": 0}
	if t == nil {
		return out
	}
	t.queryMu.Lock()
	calls := map[string]int{}
	for name, count := range t.queryCalls {
		calls[name] = count
	}
	omissions := t.queryOmissions
	bytes := t.queryBytes
	t.queryCalls = map[string]int{}
	t.queryOmissions, t.queryBytes = 0, 0
	t.queryMu.Unlock()
	out["calls"] = calls
	out["omissions"] = omissions
	out["bytes"] = bytes
	return out
}

// PeerOps is the engine-side registry for worker-to-worker resource requests.
// The agent package only sees this interface so it does not depend on server.
type PeerOps interface {
	CreatePeerRequest(fromIntentID, toIntentID int64, requestType, reason string) (string, error)
	AnswerPeerRequest(receiverIntentID int64, requestID, answer, reason string) error
	CancelPeerRequest(fromIntentID int64, requestID string) error
	ReleasePeerRequest(receiverIntentID int64, requestID string) error
	RequestPeerArbitration(fromIntentID int64, requestID, reason string) error
}

// SetGuardAttributions wires the G5 observer's counters into the overview.
func (t *ToolSet) SetGuardAttributions(fn func() map[string]int) { t.guardAttributions = fn }

// SetEvidenceHealth wires the task-level report-quote aggregate into the
// planner projection. A nil callback omits the block (task-less tool sets).
func (t *ToolSet) SetEvidenceHealth(fn func(taskID int64) (db.FindingEvidenceHealth, error)) {
	t.evidenceHealth = fn
}

// SetHostToolHealth wires the read-only host CLI summary into graph_overview.
// A nil callback omits host_tools (task-less tool sets and tests).
func (t *ToolSet) SetHostToolHealth(fn func() map[string]any) {
	t.hostToolHealth = fn
}

// SetPeerOps wires the per-task peer request registry. Workers set it on each
// run; other agents leave it nil so the tools stay unavailable.
func (t *ToolSet) SetPeerOps(ops PeerOps) { t.peerOps = ops }

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
	// HumanNeeded reports that this run hit a point only a human can pass (captcha,
	// MFA, SSO login, an approval, a jump host) and said so through record_fact's
	// need_human flag. The engine parks the intent in `paused` instead of closing it
	// as done, so the slot frees up for other lanes and the human can resume it.
	HumanNeeded bool
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetMutationLeaseManager binds the task-shared mutation lease manager.
func (t *ToolSet) SetMutationLeaseManager(m *MutationLeaseManager) {
	if t != nil {
		t.mutationLeases = m
	}
}

// SetOpenIntentCap bounds a Planner-like run's open frontier. Non-engine callers
// (the triage followup path) use it so the same cap check applies outside
// engine-built tool sets.
func (t *ToolSet) SetOpenIntentCap(n int) {
	if t != nil && n > 0 {
		t.openIntentCap = n
	}
}

// SetArtifactRoots configures the working directories allowed to satisfy
// artifact:<path> references in record_fact and report_finding. Empty leaves
// artifact validation structural-only (used by unit tests without disk files).
func (t *ToolSet) SetArtifactRoots(dirs ...string) {
	var clean []string
	for _, d := range dirs {
		if s := strings.TrimSpace(d); s != "" {
			clean = append(clean, s)
		}
	}
	t.artifactRoots = clean
}

// SetSandboxRuntime wires the optional Docker sandbox used by python_exec.
// A nil value keeps host execution; a non-nil value with Err set refuses calls
// without falling back to the host.
func (t *ToolSet) SetSandboxRuntime(opts *SandboxOptions) {
	if t != nil {
		t.sandbox = opts
	}
}

// SetHTTPConfig supplies the proxy tag, MITM CA, cookie dir and artifact dir used
// by the in-process http_request tool of this run.
func (t *ToolSet) SetHTTPConfig(cfg HTTPRequestConfig) { t.httpCfg = cfg }

// SetServiceDefenses wires the task's protection tracker into http_request,
// waf_check and the planner/worker context summaries.
func (t *ToolSet) SetServiceDefenses(sd *ServiceDefenses) { t.defenses = sd }

// SetPivotManager wires the task-scoped pivot sessions (pivot_*, net_probe,
// ssh_exec, db_inspect, tcp_send, http_request pivot routing).
func (t *ToolSet) SetPivotManager(m *pivot.Manager) { t.pivots = m }

// SetCredentialService wires the task-scoped encrypted credential ledger. The
// agent package only sees this interface, so it never imports server.
func (t *ToolSet) SetCredentialService(s CredentialService) { t.creds = s }

// SetCredentialAttemptLimit wires credentials.max_attempts_per_target for the
// controlled authentication verifier.
func (t *ToolSet) SetCredentialAttemptLimit(n int) {
	if n > 0 {
		t.credentialAttemptLimit = n
	}
}

// SetFootholdStore wires task_footholds persistence for pivot lifecycles and
// probed private subnets.
func (t *ToolSet) SetFootholdStore(s FootholdStore) { t.footholds = s }

// SetEgressGuard wires the unified outbound gate used by every built-in socket
// tool. A nil guard makes those tools refuse instead of dialing unchecked.
func (t *ToolSet) SetEgressGuard(g *egress.Guard) { t.egress = g }

// SetAuthLimiter wires the shared authentication-storm limiter for raw_path and
// credential_verify HTTP login.
func (t *ToolSet) SetAuthLimiter(l *egress.AuthLimiter) { t.authLimit = l }

// SetRawTrafficRecorder wires the traffic store used by http_request(raw_path).
func (t *ToolSet) SetRawTrafficRecorder(r RawTrafficRecorder) { t.rawTraffic = r }

// SetTrafficEvidenceReader wires the read side used by the internal response
// diff library's traffic:<id> sources. A nil reader makes that source unavailable.
func (t *ToolSet) SetTrafficEvidenceReader(r TrafficEvidenceReader) { t.trafficEv = r }

// SetListenerManager wires the task-scoped TCP callback receiver.
func (t *ToolSet) SetListenerManager(m *ListenerManager) { t.listeners = m }

// SetAutoPivotScope wires the task's auto pivot scope policy into outbound checks.
func (t *ToolSet) SetAutoPivotScope(v bool) { t.autoPivotScope = v }

// SetPivotCloudMetadata wires the task's cloud metadata switch into outbound checks.
func (t *ToolSet) SetPivotCloudMetadata(v bool) { t.pivotCloudMetadata = v }

// SetBudgetProgress wires the task's elapsed/total wall-clock budget (seconds).
func (t *ToolSet) SetBudgetProgress(fn func(context.Context) (spent, total float64)) {
	t.budgetProgress = fn
}

// httpRequest is the in-process HTTP tool. The configuration is resolved per call
// so a worker's task/intent-tagged proxy and cookie dir apply without rebuilding
// the tool list.
func (t *ToolSet) httpRequest() actool.CoreTool {
	return NewHTTPRequestToolDynamic(t.resolvedHTTPConfig)
}

// resolvedHTTPConfig binds the per-run proxy, cookie, artifact and egress wiring
// for http_request and the internal response diff library.
func (t *ToolSet) resolvedHTTPConfig(ctx context.Context) HTTPRequestConfig {
	cfg := HTTPRequestConfig{}
	switch {
	case t.httpCfg.Proxy != "" || t.httpCfg.CACert != "" ||
		t.httpCfg.CookieDir != "" || t.httpCfg.ArtifactDir != "" ||
		t.httpCfg.OnResponse != nil:
		cfg = t.httpCfg
	case HTTPConfigFor != nil:
		cfg = HTTPConfigFor(ctx)
	}
	if t.as != nil && t.taskID > 0 {
		prev := cfg.OnResponse
		cfg.OnResponse = func(u *url.URL, status int, hdr http.Header, body []byte, pivot string) {
			if prev != nil {
				prev(u, status, hdr, body, pivot)
			}
			t.recordDiscoveredHTTPService(u, status, hdr, body, pivot)
		}
	}
	cfg.TaskID = t.taskID
	ri := RunInfoFrom(ctx)
	if cfg.TaskID <= 0 && ri.TaskID > 0 {
		cfg.TaskID = ri.TaskID
	}
	cfg.Credentials = t.creds
	cfg.Pivots = t.pivots
	cfg.Egress = t.guardRef()
	cfg.AuthLimiter = t.authLimit
	cfg.RawRecorder = t.rawTraffic
	cfg.AutoPivotScope = t.autoPivotScope
	cfg.PivotCloudMetadata = t.pivotCloudMetadata
	cfg.Defenses = t.defenses
	if ri.IntentID > 0 {
		cfg.IntentID = ri.IntentID
	}
	if t.mutationLeases != nil && cfg.TaskID > 0 && cfg.IntentID > 0 && cfg.BeforeRedirect == nil {
		leases := t.mutationLeases
		taskID, intentID := cfg.TaskID, cfg.IntentID
		cfg.BeforeRedirect = func(ctx context.Context, req *http.Request) error {
			if req == nil || req.URL == nil || isReadOnlyHTTPMethod(req.Method) {
				return nil
			}
			hosts := normalizeLeaseHosts([]string{req.URL.Hostname()})
			if len(hosts) == 0 {
				return nil
			}
			_, err := leases.AcquireAll(taskID, hosts, intentID)
			return err
		}
	}
	return cfg
}

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// SetPlannerOverviewBudget overrides the planner projection byte budget. Values
// outside the engineering range are clamped; zero restores the default.
func (t *ToolSet) SetPlannerOverviewBudget(bytes int) {
	if t == nil {
		return
	}
	if bytes <= 0 {
		t.plannerOverviewBytes = 0
		return
	}
	if bytes < 2048 {
		bytes = 2048
	}
	if bytes > 131072 {
		bytes = 131072
	}
	t.plannerOverviewBytes = bytes
}

func (t *ToolSet) plannerOverviewLimit() int {
	if t != nil && t.plannerOverviewBytes > 0 {
		return t.plannerOverviewBytes
	}
	return plannerOverviewMaxBytes
}

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or a string, including the
// display forms "#14825", "intent:14825", "fact:14825", "asset:42" ("" / 0 → 0).
func pid(raw json.RawMessage) int64 { return looseID(raw) }

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func boolp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeToolRaw(name, desc, schema, false, run)
}

// writeToolRaw builds a write tool that may parse its own arguments. RawInput is
// set only for tools whose handler answers every malformed shape with a readable
// tool error instead of letting the harness reject the call before it runs.
func writeToolRaw(name, desc string, schema map[string]any, rawInput bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema, RawInput: rawInput,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// writeExpToolRaw is writeExpTool for a tool that repairs its own arguments.
func (t *ToolSet) writeExpToolRaw(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeToolRaw(name, desc, schema, true, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		t.recordQueryCall(name)
		if t.ts == nil {
			return actool.Errorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Kind == db.KindFact {
		m["fact_type"] = n.FactType()
	}
	if state, reason, _ := db.ReviewState(n); state == db.ObservationReviewNeedsReview {
		m["review_state"] = state
		if reason != "" {
			m["review_reason"] = reason
		}
	}
	if rid := n.RouteID(); rid > 0 {
		m["route_id"] = rid
	}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

func compactCheckpoint(n *db.Node, p db.FactPayload) map[string]any {
	m := map[string]any{
		"id": n.ID, "fact_type": db.FactTypeCheckpoint,
		"route_id": p.RouteID, "path_phase": p.PathPhase,
		"phase": p.PathPhase, "summary": p.Summary,
		"intent_id": p.IntentID, "run_id": p.CreatedByRun,
		"budget_used": p.BudgetUsed,
	}
	if p.Objective != "" {
		m["objective"] = p.Objective
	}
	if len(p.NextActions) > 0 {
		m["next_actions"] = p.NextActions
	}
	if len(p.AttemptedActions) > 0 {
		m["attempted_actions"] = p.AttemptedActions
	}
	if len(p.EvidenceRefs) > 0 {
		m["evidence_refs"] = p.EvidenceRefs
	}
	if len(p.ConfirmedClaimIDs) > 0 {
		m["confirmed_claim_ids"] = p.ConfirmedClaimIDs
	}
	if len(p.OpenHypothesisIDs) > 0 {
		m["open_hypothesis_ids"] = p.OpenHypothesisIDs
	}
	if len(p.FindingIDs) > 0 {
		m["finding_ids"] = p.FindingIDs
	}
	if p.SettlementReason != "" {
		m["settlement_reason"] = p.SettlementReason
	}
	if p.LastProductiveAt != "" || p.ConsecutiveUnproductiveRuns > 0 || p.ChannelFailureCount > 0 ||
		p.LastChannelFailure != "" || p.AutoContinuationCount > 0 || p.HandoffNote != "" {
		m["run_health"] = compactCheckpointRunHealth(p)
	}
	return m
}

func compactCheckpointRunHealth(p db.FactPayload) map[string]any {
	m := map[string]any{
		"unproductive_runs":       p.ConsecutiveUnproductiveRuns,
		"last_productive_at":      p.LastProductiveAt,
		"channel_failure":         p.LastChannelFailure,
		"auto_continuation_count": p.AutoContinuationCount,
		"handoff_note":            p.HandoffNote,
	}
	if p.ChannelFailureCount != 0 {
		m["channel_failure_count"] = p.ChannelFailureCount
	}
	return m
}

func compactCandidate(n *db.Node, p db.FactPayload) map[string]any {
	m := map[string]any{
		"id": n.ID, "fact_type": db.FactTypeFindingCandidate,
		"route_id": p.RouteID, "summary": p.Summary,
		"validation_state": p.ValidationState,
	}
	if p.Confidence != "" {
		m["confidence"] = p.Confidence
	}
	if len(p.ClaimIDs) > 0 {
		m["claim_ids"] = p.ClaimIDs
	}
	if len(p.EvidenceRefs) > 0 {
		m["evidence_refs"] = p.EvidenceRefs
	}
	return m
}

func appendUniqueInt64(dst []int64, values ...int64) []int64 {
	seen := make(map[int64]bool, len(dst)+len(values))
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range values {
		if v > 0 && !seen[v] {
			seen[v] = true
			dst = append(dst, v)
		}
	}
	return dst
}

// countDistinctTargetHosts 统计一组资产分别归属多少台目标主机。同一个 IP 上的
// ip 资产、其 service 资产与 endpoint 资产属于同一台主机，只算一个；域名按
// DomainKey 归一，URL 取其主机名。同一 IP 后承载多个域名的虚拟主机按域名各算
// 一个目标，只有唯一映射的域名与 IP 资产才归并。查不到资产时按资产 id 各算
// 一个，避免把校验失败误判成单目标。没有 AssetStore 的纯内存单测保持按资产
// 个数判断。
func countDistinctTargetHosts(as *db.AssetStore, assetIDs []int64) (int, error) {
	unique := appendUniqueInt64(nil, assetIDs...)
	if len(unique) <= 1 || as == nil {
		return len(unique), nil
	}
	assets, err := as.GetByIDs(unique)
	if err != nil {
		return 0, err
	}
	byID := make(map[int64]*db.Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}
	type hostOwner struct {
		id     int64
		domKey string
		ipKey  string
	}
	owners := make([]hostOwner, 0, len(unique))
	for _, id := range unique {
		owner := hostOwner{id: id}
		if ast := byID[id]; ast != nil {
			if d := db.DomainKey(ast.Domain); d != "" {
				owner.domKey = "dom:" + d
			}
			if parsed := net.ParseIP(strings.TrimSpace(ast.IP)); parsed != nil {
				owner.ipKey = "ip:" + parsed.String()
			}
			if astURL := strings.TrimSpace(ast.URL); astURL != "" && (owner.domKey == "" || owner.ipKey == "") {
				if u, err := url.Parse(astURL); err == nil && u.Hostname() != "" {
					if parsed := net.ParseIP(u.Hostname()); parsed != nil {
						if owner.ipKey == "" {
							owner.ipKey = "ip:" + parsed.String()
						}
					} else if d := db.DomainKey(u.Hostname()); d != "" && owner.domKey == "" {
						owner.domKey = "dom:" + d
					}
				}
			}
		}
		owners = append(owners, owner)
	}
	// 域名与 IP 同时已知的资产建立唯一映射；同一 IP 对应多个域名时该映射失效，
	// 每个域名仍各自算一个目标。
	ipToDom := map[string]string{}
	ipAmbiguous := map[string]bool{}
	for _, owner := range owners {
		if owner.domKey == "" || owner.ipKey == "" {
			continue
		}
		if prev, ok := ipToDom[owner.ipKey]; ok && prev != owner.domKey {
			ipAmbiguous[owner.ipKey] = true
			continue
		}
		ipToDom[owner.ipKey] = owner.domKey
	}
	hosts := make(map[string]bool, len(unique))
	for _, owner := range owners {
		switch {
		case owner.domKey != "":
			hosts[owner.domKey] = true
		case owner.ipKey != "":
			if !ipAmbiguous[owner.ipKey] {
				if dom, ok := ipToDom[owner.ipKey]; ok {
					hosts[dom] = true
					continue
				}
			}
			hosts[owner.ipKey] = true
		default:
			hosts[fmt.Sprintf("asset:%d", owner.id)] = true
		}
	}
	return len(hosts), nil
}

// effectiveFindingTriageState returns the finding's triage state as it stands
// right now: an explicit payload value wins over the node state, and a
// confirmation whose evidence version moved on is reported as verifying. The
// planner overview and the goal gate therefore agree on one verdict.
func effectiveFindingTriageState(n *db.Node, payload map[string]any) string {
	state := ""
	if payload != nil {
		if ts, ok := payload["triage_state"].(string); ok {
			state = strings.TrimSpace(ts)
		}
	}
	if state == "" && n != nil {
		state = n.State
	}
	if state == TriageConfirmed && ConfirmationIsStale(n) {
		return TriageVerifying
	}
	return state
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	// triage_state 是自动分诊的真实核验状态（confirmed/verifying）；过期确认
	// 降级为 verifying，与 prove_goal 的判定一致。
	m["triage_state"] = effectiveFindingTriageState(n, p)
	if state, reason, _ := db.ReviewState(n); state == db.ObservationReviewNeedsReview {
		m["review_state"] = state
		if reason != "" {
			m["review_reason"] = reason
		}
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			now := time.Now()
			for _, n := range f {
				if n.Inherited && n.Kind == db.KindFact {
					if ok, _ := db.CanInheritFact(n, now); !ok {
						continue
					}
				}
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets/asset_neighbors。",
		obj(map[string]any{"id": idp("探索图节点 id(非资产 id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id 必填"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets / asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", id)), nil
			}
			if n.Inherited && n.Kind == db.KindFact {
				if ok, why := db.CanInheritFact(n, time.Now()); !ok {
					return actool.Errorf(fmt.Sprintf("关联任务节点 #%d 受继承与有效期策略限制，不能跨任务读取（%s）", id, why)), nil
				}
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n.Kind == db.KindIntent {
				if timing, terr := t.ts.IntentTiming(n.ID); terr == nil && timing.Segmentable {
					raw, _ := json.Marshal(n)
					var obj map[string]any
					if json.Unmarshal(raw, &obj) == nil {
						obj["timing"] = timing
						return jsonResult(obj)
					}
				}
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
type routeBudgetItem struct {
	MaxToolCalls   int `json:"max_tool_calls"`
	MaxInputTokens int `json:"max_input_tokens"`
	MaxWallSeconds int `json:"max_wall_seconds"`
}

type intentItem struct {
	Summary          string            `json:"summary"`
	AssetIDs         []json.RawMessage `json:"asset_ids"`
	ParentIDs        []json.RawMessage `json:"parent_ids"`
	Priority         int               `json:"priority"`
	ContinuationOf   json.RawMessage   `json:"continuation_of"`
	RouteKind        string            `json:"route_kind"`
	Objective        string            `json:"objective"`
	Phase            string            `json:"phase"`
	ExpectedEvidence []string          `json:"expected_evidence"`
	SuccessCondition string            `json:"success_condition"`
	// Effort is the discrete run tier (probe/standard/deep). It replaces the
	// model-authored numeric budget: the engine maps it to turn/cycle limits.
	Effort string `json:"effort"`
	// Dimension is the technique axis the planner selected for this direction.
	// Empty/unknown normalizes to "other"; it is never inferred from summary.
	Dimension string `json:"dimension"`
	// Risk is the declared operational risk of this direction (low/medium/high/
	// unknown). It is planning metadata; enforcement still comes from the task
	// authorization profile, not from this label.
	Risk string `json:"risk"`
	// Tactics are declared multi-label tags. They are evidence-independent
	// planning metadata; the planner may keep "unknown" and must not infer a
	// tactic from a single target response.
	Tactics []string `json:"tactics"`
	// Budget stays parseable so historical JSON (and older prompts/tests) still
	// load; it is no longer enforced and is not taught to the model.
	Budget routeBudgetItem `json:"budget"`
	// GoalIDs names the task goals this direction advances.
	GoalIDs []json.RawMessage `json:"goal_ids"`
	// DependsOn declares the prerequisite groups evaluated before the intent is
	// claimed. A continuation inherits these when the field is omitted.
	DependsOn []db.IntentDependencyGroup `json:"depends_on"`
	// RouteID is set only by the internal automatic-followup path. It reuses the
	// finding's route; model input cannot inject it because the field is not
	// JSON-decoded.
	RouteID int64 `json:"-"`
	// Chain* describe the automatic followup lineage in the intent payload, so
	// the planner can recognise why a followup exists without re-reading the
	// finding.
	ChainParentFindingID int64  `json:"-"`
	ChainKind            string `json:"-"`
	ChainExpectedImpact  string `json:"-"`
	// WaitForLease marks an intent whose worker should check/wait for a host
	// mutation lease before writing instead of immediately conflicting.
	WaitForLease bool `json:"wait_for_lease"`
}

func intentWantsLeaseWait(intent *db.Node) bool {
	if intent == nil || len(intent.Payload) == 0 {
		return false
	}
	var p struct {
		WaitForLease bool `json:"wait_for_lease"`
	}
	return json.Unmarshal(intent.Payload, &p) == nil && p.WaitForLease
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
// 约束：意图只能锚在知识节点上——observation/claim/decision/legacy、open|supported
// hypothesis、pending finding_candidate、confirmed finding；checkpoint/origin/
// rejected/expired 与不可继承的来源节点会被拒绝。顶层全新方向留空 parent_ids，
// 兜底连 origin fact。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	// Continuation ids arrive as numbers or display strings ("#14825"); parse them
	// once at the tool boundary so the object case never rejects the whole intent.
	continuationID := pid(it.ContinuationOf)
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	// Checkpoints are bookkeeping, not knowledge. Models routinely echo the
	// route's latest checkpoint into parent_ids; resolve it to the intent that
	// produced it and treat that intent like continuation_of. Other unknown ids
	// still fall through to precise validation.
	resolvedFromCheckpoint := int64(0)
	kept := parents[:0]
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err == nil && n != nil && !n.Inherited && n.Kind == db.KindFact && n.FactType() == db.FactTypeCheckpoint {
			if continuationID <= 0 {
				source, rerr := t.ts.CheckpointSourceIntentID(pidv)
				if rerr != nil {
					return 0, fmt.Errorf("解析 checkpoint %d 的来源意图失败：%w", pidv, rerr)
				}
				if source > 0 {
					if resolvedFromCheckpoint != 0 && resolvedFromCheckpoint != source {
						return 0, fmt.Errorf("parent_ids 中的 checkpoint 指向多个前序意图（#%d、#%d），请只保留一个", resolvedFromCheckpoint, source)
					}
					resolvedFromCheckpoint = source
				}
			}
			continue
		}
		kept = append(kept, pidv)
	}
	parents = kept
	if continuationID <= 0 && resolvedFromCheckpoint > 0 {
		continuationID = resolvedFromCheckpoint
	}
	// 接续（含由 checkpoint 解析出的前序意图）可以从原意图自动合成摘要；
	// 只有全新方向才必须显式给 summary，这样无效的接续会优先返回接续错误。
	if strings.TrimSpace(it.Summary) == "" && continuationID <= 0 {
		return 0, fmt.Errorf("summary 不能为空")
	}
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
		if err := t.validateIntentAnchor(n); err != nil {
			return 0, fmt.Errorf("parent_id %d 不能作为意图锚点：%w", pidv, err)
		}
	}
	var continuation *db.Node
	if continuationID > 0 {
		n, err := t.ts.GetNodeWithSources(continuationID)
		if err != nil || n == nil || n.Kind != db.KindIntent {
			return 0, fmt.Errorf("continuation_of %d 不是本任务可用的意图 id", continuationID)
		}
		if n.Inherited {
			return 0, fmt.Errorf("continuation_of %d 是关联任务的历史意图，只读，不能接续", continuationID)
		}
		if n.State == db.StateIntentDeleted {
			return 0, fmt.Errorf("continuation_of %d 已被删除，不能接续", continuationID)
		}
		if !db.IsTerminalIntentState(n.State) {
			return 0, fmt.Errorf("原意图 #%d 当前状态为 %s，仍在执行队列中，不能创建接续；运行中的意图请用 steer_work，外部失败结束后请用 retry_work", n.ID, n.State)
		}
		continuation = n
		routeID := db.ParseIntentRoute(n).RouteID
		if routeID > 0 {
			active, err := t.ts.ActiveIntentForRoute(routeID)
			if err != nil {
				return 0, fmt.Errorf("检查路线活动意图失败：%w", err)
			}
			if active != nil {
				return 0, fmt.Errorf("路线 #%d 已有活动意图 #%d（%s），不能并行接续；先等待/结束该意图，或为不同方向新建路线", routeID, active.ID, active.State)
			}
		}
	}
	goalIDs := appendUniqueInt64(nil, pidList(it.GoalIDs)...)
	if len(goalIDs) > 32 {
		return 0, fmt.Errorf("goal_ids 最多 32 个，当前 %d 个", len(goalIDs))
	}
	for _, goalID := range goalIDs {
		n, err := t.ts.GetNodeWithSources(goalID)
		if err != nil {
			return 0, fmt.Errorf("读取目标 %d 失败：%w", goalID, err)
		}
		if n == nil || n.Inherited || n.Kind != db.KindGoal {
			return 0, fmt.Errorf("goal_ids 中的 %d 不是本任务的目标节点 id", goalID)
		}
	}
	dependsOn, err := db.NormalizeIntentDependencies(it.DependsOn)
	if err != nil {
		return 0, err
	}
	if continuation != nil {
		var inherited struct {
			GoalIDs   []int64                    `json:"goal_ids"`
			DependsOn []db.IntentDependencyGroup `json:"depends_on"`
		}
		if len(continuation.Payload) > 0 {
			if err := json.Unmarshal(continuation.Payload, &inherited); err != nil {
				return 0, fmt.Errorf("读取原意图依赖失败：%w", err)
			}
		}
		if len(goalIDs) == 0 {
			goalIDs = appendUniqueInt64(nil, inherited.GoalIDs...)
			if len(goalIDs) > 32 {
				return 0, fmt.Errorf("原意图的 goal_ids 超过 32 个，不能继承")
			}
			for _, goalID := range goalIDs {
				n, err := t.ts.GetNodeWithSources(goalID)
				if err != nil || n == nil || n.Inherited || n.Kind != db.KindGoal {
					return 0, fmt.Errorf("原意图的 goal_ids 中 %d 已不是本任务目标", goalID)
				}
			}
		}
		if len(dependsOn) == 0 {
			dependsOn, err = db.NormalizeIntentDependencies(inherited.DependsOn)
			if err != nil {
				return 0, fmt.Errorf("原意图依赖无效：%w", err)
			}
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := appendUniqueInt64(nil, pidList(it.AssetIDs)...)
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产拦截校验失败：%w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "意图「%s」绑定的资产未通过测试范围校验，请停止对相关资产进行测试：", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	routeKind := strings.TrimSpace(it.RouteKind)
	if routeKind == "" {
		routeKind = "path_stage"
	}
	phase := strings.TrimSpace(it.Phase)
	if phase != "" && !db.IsRoutePhase(phase) {
		return 0, fmt.Errorf("phase 只能是 %s（留空表示尚未标注）", strings.Join(db.RoutePhases, " / "))
	}
	objective := strings.TrimSpace(it.Objective)
	successCondition := strings.TrimSpace(it.SuccessCondition)
	expectedEvidence := trimmedStrings(it.ExpectedEvidence)
	// effort is the only run-size knob the model sees; a legacy `budget` object may
	// still arrive (old prompts/tests) and is stored for history but never enforced.
	// Empty on a continuation inherits the route's tier, so a deep chain is not
	// silently demoted to standard on the next run.
	effort := db.NormalizeEffort(it.Effort)
	if strings.TrimSpace(it.Effort) == "" && continuation != nil {
		if inherited := db.ParseIntentRoute(continuation).Effort; inherited != "" {
			effort = db.NormalizeEffort(inherited)
		}
	}
	dimension := NormalizeDimension(it.Dimension)
	if strings.TrimSpace(it.Dimension) == "" && continuation != nil {
		// 接续沿用原路线的维度；历史意图缺字段仍归 other。
		dimension = NormalizeDimension(rawPayloadDimension(continuation))
	}
	risk := NormalizeIntentRisk(it.Risk)
	if strings.TrimSpace(it.Risk) != "" && risk == "" {
		return 0, fmt.Errorf("risk 只能是 low、medium、high 或 unknown")
	}
	if risk == "" && continuation != nil {
		risk = NormalizeIntentRisk(rawPayloadRisk(continuation))
	}
	tactics, tacticsOK := NormalizeIntentTactics(it.Tactics)
	if !tacticsOK {
		return 0, fmt.Errorf("tactics 只能使用 %s", strings.Join(TacticalChoices, "、"))
	}
	if len(tactics) == 0 && continuation != nil {
		tactics, _ = NormalizeIntentTactics(rawPayloadTactics(continuation))
	}
	if t.worker != "human" && t.ts != nil && t.taskID > 0 && t.as != nil &&
		(effort == db.EffortStandard || effort == db.EffortDeep) && len(anchors) > 0 {
		rows, err := t.as.GetByIDs(anchors)
		if err != nil {
			return 0, fmt.Errorf("检查目标收口状态失败：%w", err)
		}
		for _, row := range rows {
			for _, host := range assetClosureHosts(row) {
				closed, reason, err := t.ts.TargetClosed(t.taskID, host)
				if err != nil {
					return 0, fmt.Errorf("检查目标收口状态失败：%w", err)
				}
				if closed {
					if strings.TrimSpace(reason) == "" {
						reason = "未填写原因"
					}
					return 0, fmt.Errorf("目标 %s 已标记收口（原因：%s）；如确需重开，先用 record_fact 记录 target_reopened 并附证据", host, reason)
				}
			}
		}
	}
	// 非 probe 档位的意图只验证一个目标：多目标会被同一份上下文互相干扰，
	// 也会让后续阶段拿不到干净现场。广度测绘用 probe；多目标按单个主机或服务
	// 分别提交为独立意图。
	if t.worker != "human" && effort != db.EffortProbe {
		distinctHosts, err := countDistinctTargetHosts(t.as, anchors)
		if err != nil {
			return 0, fmt.Errorf("检查目标资产主机归属失败：%w", err)
		}
		if distinctHosts > 1 {
			return 0, fmt.Errorf("effort=%s 的验证与利用意图只能绑定单个目标资产（当前传入 %d 个 asset_ids）；广度存活或端口测绘请改用 effort=\"probe\"，多目标深入验证请按单个主机或服务分别提交为独立意图放入 intents 数组批量提交", effort, len(anchors))
		}
	}
	// The legacy numeric budget is never enforced, so it must never reject a call
	// either: a model still echoing the old schema (or a stale prompt) gets its
	// numbers persisted for history and nothing more. Non-positive values are
	// dropped (0 = unlimited) instead of failing the intent.
	budget := db.RouteBudget{
		MaxToolCalls:   max(it.Budget.MaxToolCalls, 0),
		MaxInputTokens: max(it.Budget.MaxInputTokens, 0),
		MaxWallSeconds: max(it.Budget.MaxWallSeconds, 0),
	}
	requestedBudget := budget
	// A continuation inherits the route identity and the remaining cumulative
	// budget. The model cannot choose a different route id here; the source intent
	// is the authority.
	routeID := int64(0)
	checkpointID := int64(0)
	budgetUsed := db.RouteBudgetUsed{}
	routeStartedAt := ""
	autoForkedFrom := int64(0)
	if continuation == nil && it.RouteID > 0 {
		// Automatic followups stay on the finding's route. A zero route falls
		// through to AddIntentWithEdges, which assigns a fresh route id.
		routeID = it.RouteID
	}
	if continuation != nil {
		cr := db.ParseIntentRoute(continuation)
		routeID = cr.RouteID
		if routeKind == "path_stage" && cr.RouteKind != "" {
			routeKind = cr.RouteKind
		}
		if objective == "" {
			objective = cr.Objective
		}
		if phase == "" {
			phase = cr.PathPhase
		}
		if len(expectedEvidence) == 0 {
			expectedEvidence = cr.ExpectedEvidence
		}
		if successCondition == "" {
			successCondition = cr.SuccessCondition
		}
		budget = mergeRouteBudget(budget, cr.Budget)
		checkpointID = cr.CheckpointFactID
		budgetUsed = cr.BudgetUsed
		routeStartedAt = cr.RouteStartedAt
		if latest, err := t.ts.LatestCheckpointForRoute(routeID); err != nil {
			return 0, fmt.Errorf("读取路线 checkpoint 失败：%w", err)
		} else if latest != nil {
			cp := db.ParseFactPayload(latest.Payload)
			checkpointID = latest.ID
			budgetUsed = cp.BudgetUsed
			if cp.RouteStartedAt != "" {
				routeStartedAt = cp.RouteStartedAt
			}
		}
		// A continuation inherits the route; the autonomy guard needs the union of
		// the intent's own assets and the route's assets to recognise evidence from
		// the same target.
		routeAssets := appendUniqueInt64(intentAssetIDs(continuation), anchors...)
		// The single-target rule must see the MERGED asset set: a multi-target
		// probe route promoted in place to standard/deep would keep several
		// targets on one route and defeat the per-route cooldown.
		if t.worker != "human" && effort != db.EffortProbe {
			distinctHosts, err := countDistinctTargetHosts(t.as, routeAssets)
			if err != nil {
				return 0, fmt.Errorf("检查目标资产主机归属失败：%w", err)
			}
			if distinctHosts > 1 {
				// A multi-target survey route cannot be promoted in place: the
				// single-target rule exists so validation gets a clean scene. Fork an
				// independent route for this intent while keeping the lineage edge to
				// the original (added below). The caller must name the one target.
				if len(anchors) == 0 {
					return 0, fmt.Errorf("多目标路线 #%d 接续 effort=%s 会自动分叉为单目标路线，请同时传入本次要验证的单个 asset_id", routeID, effort)
				}
				routeID = 0
				checkpointID = 0
				budgetUsed = db.RouteBudgetUsed{}
				budget = requestedBudget
				routeStartedAt = ""
				autoForkedFrom = continuation.ID
			}
		}
		if autoForkedFrom == 0 {
			done, msg, err := t.suspendedRouteMessage(routeID, effort, routeAssets, parents)
			if err != nil {
				return 0, err
			}
			if done {
				return 0, fmt.Errorf("%s", msg)
			}
		}
	}
	// 终局门禁必须在接续继承之后判定：模型按提示词省略 phase 时，有效 phase
	// 来自原路线（cleanup/evidence/verification 合法），不能拿空 phase 误拒。
	if err := t.endgameGate(phase); err != nil {
		return 0, err
	}
	// Foothold self-addresses and gateways are demoted: an own interface is never an
	// external lateral target, and a gateway needs independent credentials/evidence
	// before a deep intent is scheduled against it.
	if t.as != nil && len(anchors) > 0 {
		if assets, aerr := t.as.GetByIDs(anchors); aerr == nil {
			selfIPs, footholdAssets := t.footholdSelfTargets()
			for _, asset := range assets {
				if asset == nil {
					continue
				}
				if ip := net.ParseIP(strings.TrimSpace(asset.IP)); ip != nil && selfIPs[ip.String()] && !footholdAssets[asset.ID] {
					return 0, fmt.Errorf("asset #%d（%s）是当前立足点自身接口地址，不能作为外部横向目标", asset.ID, asset.IP)
				}
				if assetNetworkRole(asset) == "gateway" && effort == db.EffortDeep && len(parents) == 0 && continuation == nil {
					return 0, fmt.Errorf("asset #%d（%s）是网关地址，已降权：分配 deep 意图前需提供来自其他目标的凭据或证据（parent_ids 或 continuation_of）", asset.ID, asset.IP)
				}
			}
		}
	}
	// 接续意图允许省略 summary：由原意图摘要与本次 objective 合成一句可读描述，
	// 避免模型为了补摘要而多一轮往返。
	if continuation != nil && strings.TrimSpace(it.Summary) == "" {
		prior := strings.TrimSpace(intentSummary(t.ts, continuation.ID))
		if prior == "?" {
			prior = ""
		}
		switch {
		case objective != "" && prior != "":
			it.Summary = fmt.Sprintf("接续 #%d（%s）：%s", continuation.ID, oneLineRunes(prior, 60), objective)
		case objective != "":
			it.Summary = fmt.Sprintf("接续 #%d：%s", continuation.ID, objective)
		case prior != "":
			it.Summary = fmt.Sprintf("接续 #%d：%s", continuation.ID, oneLineRunes(prior, 80))
		default:
			it.Summary = fmt.Sprintf("接续意图 #%d", continuation.ID)
		}
	}
	if routeStartedAt == "" {
		routeStartedAt = time.Now().UTC().Format(time.RFC3339)
	}
	payload := map[string]any{
		"summary":          it.Summary,
		"route_kind":       routeKind,
		"route_started_at": routeStartedAt,
	}
	if routeID > 0 {
		payload["route_id"] = routeID
	}
	if objective != "" {
		payload["objective"] = objective
	}
	if phase != "" {
		payload["phase"] = phase
		payload["path_phase"] = phase
	}
	if len(expectedEvidence) > 0 {
		payload["expected_evidence"] = expectedEvidence
	}
	if successCondition != "" {
		payload["success_condition"] = successCondition
	}
	payload["effort"] = effort
	payload["dimension"] = dimension
	if it.WaitForLease {
		payload["wait_for_lease"] = true
	}
	if risk != "" {
		payload["risk"] = risk
	}
	if len(tactics) > 0 {
		payload["tactics"] = tactics
	}
	if it.ChainParentFindingID > 0 {
		payload["chain_parent_finding_id"] = it.ChainParentFindingID
		if it.ChainKind != "" {
			payload["chain_kind"] = it.ChainKind
		}
		if it.ChainExpectedImpact != "" {
			payload["chain_expected_impact"] = it.ChainExpectedImpact
		}
	}
	if !budget.Empty() {
		// Legacy bookkeeping only: persisted so historical arithmetic stays
		// readable and Checkpoint statistics keep accumulating. Nothing enforces it.
		payload["budget"] = budget
	}
	if checkpointID > 0 {
		payload["checkpoint_fact_id"] = checkpointID
	}
	if budgetUsed != (db.RouteBudgetUsed{}) {
		payload["route_budget_used"] = budgetUsed
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(goalIDs) > 0 {
		payload["goal_ids"] = goalIDs
	}
	if len(dependsOn) > 0 {
		payload["depends_on"] = dependsOn
	}
	if continuation != nil {
		if autoForkedFrom == 0 {
			payload["continuation_of"] = continuation.ID
		}
		payload["parent_intent_id"] = continuation.ID
	}
	if autoForkedFrom > 0 {
		payload["auto_forked_from"] = autoForkedFrom
		payload["parent_ids"] = []int64{autoForkedFrom}
	}
	decisionChoice, decisionReason := "explore", "planner_new_direction"
	if continuation != nil || autoForkedFrom > 0 {
		decisionChoice, decisionReason = "continue", "planner_continuation"
	}
	if len(parents) > 0 {
		decisionChoice, decisionReason = "continue", "planner_followup"
	}
	payload["scheduler_decision"] = map[string]any{
		"choice": decisionChoice, "reason": decisionReason,
		"at": time.Now().UTC().Format(time.RFC3339),
	}
	// 目标级软预警：同一目标组连续多次无目标级推进时，非人工意图必须声明新的
	// 未测假设并降权。硬让位（parked/closed）已由路线守卫与收口检查在前拦截；
	// 这里只做可解释的降权，不阻断新的验证方向。
	if t.worker != "human" && t.ts != nil && t.taskID > 0 && len(anchors) > 0 && continuation == nil {
		if hosts := t.targetHostsForAssets(anchors); len(hosts) > 0 {
			if healthByHost, herr := t.ts.TargetHealthForHosts(hosts); herr == nil {
				for _, health := range healthByHost {
					switch health.State {
					case db.TargetStateParked:
						// Hard parking is only justified while the task still has an
						// uncovered target to spend the remaining budget on.
						if t.as != nil {
							if _, remaining, lerr := t.as.ListUntestedAssetsWithSources(t.taskID, "", 1, 0); lerr == nil && remaining == 0 {
								priority = max(priority-2, 1)
								continue
							}
						}
						return 0, fmt.Errorf("目标 %s 已因长期无目标级推进进入 parked 状态；请先补充新凭据/新通道或由人工确认后再派", health.TargetKey)
					case db.TargetStateSoft:
						if len(parents) == 0 {
							return 0, fmt.Errorf("目标 %s 已连续 %d 棒无目标级推进；新意图需用 parent_ids 引用本目标的新事实/发现，或换一个未覆盖目标", health.TargetKey, health.RunsSinceLastProductive)
						}
						priority = max(priority-2, 1)
					}
				}
			}
		}
	}
	// Build all lineage edges up front; AddIntentWithEdges commits them with the
	// node, so a failed link can no longer leave an intent without its parents.
	edges := make([]db.NewEdge, 0, len(parents)+1)
	for _, parent := range parents {
		edges = append(edges, db.NewEdge{From: parent, Rel: db.RelDerivedFrom})
	}
	if continuation != nil {
		edges = append(edges, db.NewEdge{From: continuation.ID, Rel: db.RelDerivedFrom})
	}
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			edges = append(edges, db.NewEdge{From: origin, Rel: db.RelDerivedFrom})
		}
	}
	id, _, err := t.ts.AddIntentWithEdges(payload, priority, anchors, t.worker, routeID, edges)
	if err != nil {
		return 0, err
	}
	return id, nil
}

func (t *ToolSet) targetHostsForAssets(ids []int64) []string {
	if t == nil || t.as == nil || len(ids) == 0 {
		return nil
	}
	rows, err := t.as.GetByIDs(ids)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		for _, host := range assetClosureHosts(row) {
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}

// openIntentCapError returns a planner-facing capacity error, or "" when a new
// intent of extra size fits. Write tools run exclusively in the harness, so the
// count here and the insert by the caller form one serialized operation.
func (t *ToolSet) openIntentCapError(extra int) (string, error) {
	if t.worker != "planner" || t.openIntentCap <= 0 {
		return "", nil
	}
	openCount, err := t.ts.CountOpenIntents()
	if err != nil {
		return "", err
	}
	if openCount+extra <= t.openIntentCap {
		return "", nil
	}
	open, err := t.ts.ListOpenIntents(openCount)
	if err != nil {
		return "", err
	}
	now := time.Now()
	var cancelable []string
	for _, in := range open {
		if in.Origin != t.worker {
			continue
		}
		label := fmt.Sprintf("#%d(p%d)", in.ID, in.Priority)
		if intentWaitingNow(in, now) {
			label += "，等待中"
		}
		cancelable = append(cancelable, label)
		if len(cancelable) >= 6 {
			break
		}
	}
	if len(cancelable) == 0 {
		cancelable = append(cancelable, "无可取消的 Planner open 意图（队列由其他来源占用）")
	}
	return fmt.Sprintf("open Intent 上限 %d，当前 %d，本次提交 %d；先取消低优先级方向：%s",
		t.openIntentCap, openCount, extra, strings.Join(cancelable, ", ")), nil
}

// intentWaitingNow reports whether an open intent is held by a retry backoff or
// a dependency wait — the same gates Frontier applies. Such an intent occupies
// an open slot without being claimable.
func intentWaitingNow(n *db.Node, now time.Time) bool {
	if n == nil {
		return false
	}
	var payload struct {
		RetryUnix               int64 `json:"retry_unix"`
		DependencyWaitUntilUnix int64 `json:"dependency_wait_until_unix"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return false
	}
	unix := now.Unix()
	return payload.RetryUnix > unix || payload.DependencyWaitUntilUnix > unix
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n"+
		"★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。",
		obj(map[string]any{
			"intents":           map[string]any{"type": "array", "description": "【优先用这个】要新增的探索方向数组，按顺序处理。每个元素字段同下方顶层字段（summary/asset_ids/parent_ids/priority/continuation_of/objective/phase/expected_evidence/success_condition/effort/dimension/goal_ids/depends_on/wait_for_lease）。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":           str("[单条] 一句话描述这个探索方向：做什么+为什么。已写清方向即可，不依赖资产 id。"),
			"asset_ids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要测试/攻击的【目标资产 id】（尽量传，来自 list_assets）：effort=\"probe\" 的广度存活或端口测绘可绑定多个资产 id；effort=\"standard\" / \"deep\" 的漏洞验证与利用每条意图至多绑定 1 个目标资产，多台目标主机或服务请分别放入 intents 数组批量提交。用于覆盖去重与资产链路；纯全局侦察且确实没有具体目标资产时才留空。"},
			"parent_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/发现(finding)】综合得出。**只能填已存在的 fact/finding 节点 id,不能填意图/目标/提示**——意图必须锚在已确认知识上,发现驱动而非凭空规划。多个事实共同产生一个新意图就传多个;顶层全新侦察方向请留空（会自动挂到任务起点 origin fact）。传入 checkpoint 时会自动解析为其来源意图并按 continuation_of 处理。"},
			"priority":          intp("优先级 0-10，默认5"),
			"continuation_of":   intp("接续的原意图 id（可选）：仅当原意图已经结束（done/blocked/exhausted/stopped）且你要换一种打法时填写。原意图仍 open/running/paused 会被拒绝；外部失败恢复请优先使用 retry_work。接续会自动继承原路线的 route_id、最近 checkpoint 与 effort；若该路线已连续两次跑干，接续需在 parent_ids 引用来自其他路线的新证据（新凭据/资产/跨路线事实），否则会被两振挂起规则拒绝。"),
			"objective":         str("本阶段要达成的路线目标（可选；新路线建议填写）。接续时留空则继承原意图。"),
			"phase":             map[string]any{"type": "string", "enum": db.RoutePhases, "description": "路线阶段（可选）：recon/validation/exploitation/privilege/lateral/objective/verification/evidence/cleanup。接续时留空则继承。"},
			"expected_evidence": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "预期证据（可选）：什么响应/差异才能证明本阶段成功或排除假设。"},
			"success_condition": str("本阶段成功条件（可选）：确认什么或排除什么。"),
			"wait_for_lease":    map[string]any{"type": "boolean", "default": false, "description": "可选，默认 false。true 表示该目标主机已有修改租约时，Worker 写操作前优先等待租约（lease_status/wait_for_lease）或先做只读工作；只读操作不占写租约。"},
			"effort": map[string]any{
				"type": "string", "enum": db.Efforts,
				"description": "本意图的运行档位（可选，默认 standard）：probe=广度测绘/端口指纹/静态盘点/单接口快探（35 轮，首个周期结束即交接）；standard=常规单靶点漏洞挖掘与闭环利用、已有凭据横向验证（80 轮，有实质进展可自主续 1 周期）；deep=多步复杂利用链、反序列化/逆向/多层内网转发（130 轮，有阶段突破可自主续 2 周期）。不用填任何数字预算——档位由引擎确定性换算。",
			},
			"dimension": map[string]any{
				"type": "string", "enum": DimensionChoices,
				"description": "本意图实际采用的测试维度（由规划者按手法选择；不确定填 other）：recon 侦察、authz 越权、injection 注入、upload 上传、ssrf SSRF、rce RCE/命令执行、credential_reuse 凭据复用、data_export 数据导出、payment 支付与业务状态、privesc 提权、lateral 横向、other 未分类。不要按摘要关键字猜测，也不要为历史意图补填。",
			},
			"risk": map[string]any{
				"type": "string", "enum": IntentRiskChoices,
				"description": "本意图声明的影响风险（可选）：low/medium/high/unknown。仅作规划与排序元数据，不替代任务授权；写操作、批量认证、持久化、生产数据修改与外发仍按 ProgramProfile 审批。",
			},
			"tactics": map[string]any{
				"type": "array", "items": map[string]any{"type": "string", "enum": TacticalChoices},
				"description": "本意图的战术标签（可选，多值）：按实际要做的手法选择，可同时保留多个；不确定填 unknown。标签只是声明，不证明横向、持久化或提权已经成立。",
			},
			"goal_ids": map[string]any{
				"type": "array", "items": map[string]any{"type": "integer"},
				"description": "本意图推进的任务目标 id 列表（可选，必须是本任务 goal 节点 id）。用于让规划者看出意图服务于哪个目标。",
			},
			"depends_on": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type":     "object",
					"required": []string{"id"},
					"properties": map[string]any{
						"id":   str("组 id，必填且在本意图内唯一"),
						"mode": map[string]any{"type": "string", "enum": []string{db.IntentDependencyAll, db.IntentDependencyAny, db.IntentDependencyHuman}, "description": "all=全部条件满足才可领取；any=任一条件满足即可；human=等待人工确认。缺省 all。"},
						"refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "依赖引用：goal:<id>、capability:<name>[@<subject>]、credential:<id>、channel:<name>、foothold:<id|name>、fact:<id>、intent:<id>、manual。human 组可为空。"},
					},
				},
				"description": "结构化依赖组（可选）。串行链的下游意图写 all 组引用上游 goal/intent/fact；多个可选入口写 any 组；验证码、MFA 或审批等待写 human 组，系统会暂停该意图直到人工 confirm_intent_dependency。",
			},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			in = normalizeIntentEnvelope(in)
			in = normalizeToolInputArrays(in, "intents", "asset_ids", "parent_ids", "expected_evidence", "goal_ids", "depends_on")
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}
			msg, err := t.openIntentCapError(len(items))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if msg != "" {
				return actool.Errorf(msg), nil
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			forks := map[string]int64{}
			for i, id := range ids {
				if id <= 0 {
					continue
				}
				n, gerr := t.ts.GetNodeWithSources(id)
				if gerr != nil || n == nil {
					continue
				}
				var p map[string]any
				if json.Unmarshal(n.Payload, &p) != nil {
					continue
				}
				if v, ok := p["auto_forked_from"].(float64); ok {
					forks[strconv.Itoa(i)] = int64(v)
				}
			}
			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				note := ""
				if v, ok := forks["0"]; ok {
					note = fmt.Sprintf(" (auto-forked from #%d)", v)
				}
				return actool.Text(fmt.Sprintf("intent created: %d%s", ids[0], note)), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if len(forks) > 0 {
				out["auto_forked_from"] = forks
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及其状态（open/met），用于判断是否达成。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "使用已确认漏洞或带可核验目标结果的事实证明目标。事务内复核证据后才连接证明节点；普通目标标记 met，复合目标需逐条给 criterion_id，开放式目标只累计交付并保持 partial。本机诊断或环境关停不能作为已确认证据。",
		obj(map[string]any{
			"goal_id":      idp("目标节点 id"),
			"evidence_id":  idp("证明它的发现/事实节点 id"),
			"criterion_id": str("复合目标必填：本次证明的验收条目 id（见目标 criteria）；同一证据不能证明多个条目，同一条目也不能换证据重复绑定。普通/开放式目标省略。"),
			"reason":       str("为什么这个证据满足该目标或该验收条目"),
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			in = normalizeToolInputArrays(in, "goal_id", "evidence_id")
			var a struct {
				GoalID      json.RawMessage `json:"goal_id"`
				EvidenceID  json.RawMessage `json:"evidence_id"`
				CriterionID json.RawMessage `json:"criterion_id"`
				Reason      string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			result, err := t.ts.ProveGoalWithCriterion(goal, ev, rawCriterionID(a.CriterionID), validateGoalProof)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("记录目标证明失败：%v", err)), nil
			}
			// An open-ended goal records the delivery but stays open; do not
			// claim it was marked met or trigger the all-goals-complete path.
			if result.OpenEnded {
				return actool.Text(fmt.Sprintf("goal %d recorded a verified delivery; open-ended goal remains open (partial), verified_deliveries=%d", goal, result.VerifiedDeliveries)), nil
			}
			if result.State != "met" {
				return actool.Text(fmt.Sprintf("goal %d not met yet；未完成验收条目：%s", goal, goalCriteriaText(result.MissingCriteria))), nil
			}
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met；本任务所有目标均已达成，任务自动判定完成", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func rawCriterionID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return strings.TrimSpace(text)
	}
	var number int64
	if json.Unmarshal(raw, &number) == nil {
		return strconv.FormatInt(number, 10)
	}
	return ""
}

func goalCriteriaText(criteria []db.GoalCriterion) string {
	if len(criteria) == 0 {
		return "无"
	}
	parts := make([]string, 0, len(criteria))
	for _, criterion := range criteria {
		parts = append(parts, fmt.Sprintf("%s=%s", criterion.ID, criterion.Text))
	}
	return strings.Join(parts, "；")
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【立即结束整个任务】——仅当你确认任务的【整体工作已经收官】时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。本工具是人工结束任务的收尾操作：它只记录结束理由，不会把未证明的目标标记为已证明，也不会替任何目标补证据。仍有未完成目标时默认拒绝；只有操作员明确要求人工收尾时才传 force=true。⚠️它不是用来“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal 逐个证明目标。",
		obj(map[string]any{
			"reason": str("结束任务的理由（说明整体工作为何已收官，不能是“本轮无新方向”这类结束本轮的理由）"),
			"force":  map[string]any{"type": "boolean", "description": "仅在操作员明确要求人工收尾时传 true。强制结束不会把任何目标标记为 met，也不会补证明。"},
		}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Reason string `json:"reason"`
				Force  bool   `json:"force"`
			}
			_ = json.Unmarshal(in, &a)
			pending := []string{}
			if t.ts != nil {
				goals, err := t.ts.ListByKind(db.KindGoal, 1000)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("读取目标状态失败，拒绝结束任务：%v", err)), nil
				}
				for _, g := range goals {
					if g.State == "met" {
						continue
					}
					goal := db.ParseGoalState(g.Payload)
					label := fmt.Sprintf("#%d %s", g.ID, goal.Text)
					switch {
					case goal.IsOpenEnded():
						label += fmt.Sprintf("（开放式目标，已验证交付 %d 次，仍未完成）", goal.VerifiedDeliveries)
					case len(goal.Criteria) > 0:
						label += "（未完成验收：" + goalCriteriaText(db.MissingGoalCriteria(goal.Criteria, goal.CriterionProofs)) + "）"
					}
					pending = append(pending, label)
				}
			}
			if len(pending) > 0 && !a.Force {
				return actool.Errorf(fmt.Sprintf("仍有 %d 个未完成目标，拒绝结束任务：%s。请先用 prove_goal 逐条证明；只有操作员明确要求人工收尾时才可传 force=true（不会把目标标记为 met，也不会补证明）。", len(pending), strings.Join(pending, "；"))), nil
			}
			if a.Force && t.worker != "human" {
				return actool.Errorf("force=true 只允许人工对话发起；自动规划与 worker 不能强制结束任务"), nil
			}
			t.GoalMet = true
			t.ManualFinish = true
			t.Reason = a.Reason
			if len(pending) > 0 {
				return actool.Text(fmt.Sprintf("acknowledged: task marked finished with force; %d 个目标保持未完成：%s", len(pending), strings.Join(pending, "；"))), nil
			}
			return actool.Text("acknowledged: task marked finished"), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeToolRaw("report_finding", "记录确认的漏洞，用 evidence 提供命令输出、日志等可验证证据。任务上下文传当前 intent_id。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。", obj(map[string]any{
		"vulnclass": str("漏洞类别"), "name": str("漏洞名称"), "severity": str("critical|high|medium|low"), "summary": str("发现摘要"),
		"dimension": map[string]any{
			"type": "string", "enum": DimensionChoices,
			"description": "可选：本次发现的手法维度（与派发意图的维度相同或更精确；不确定填 other）：recon 侦察、authz 越权、injection 注入、upload 上传、ssrf SSRF、rce RCE/命令执行、credential_reuse 凭据复用、data_export 数据导出、payment 支付与业务状态、privesc 提权、lateral 横向、other 未分类。缺失不阻止入库。",
		},
		"intent_id": idp("当前任务的意图 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id"},
		"evidence":         str("证据/PoC 文本（必填：命令输出、日志或可复现步骤；不能只写结论）"),
		"evidence_refs":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：可回查证据引用 traffic:<id> / artifact:<path> / activity:<id> / node:<id> / oast:<id>（oast_poll 返回的带外回调，盲 SSRF/XXE/RCE 用它作证）；没有流量时用命令输出文本并在 evidence 说明"},
		"evidence_hint_id": idp("可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"),
		"reproduction":     reproductionSchema(),
		"traffic_refs": map[string]any{"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 辅助证据。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持漏洞结论")}, "traffic_id")},
	}, "vulnclass", "severity", "summary", "evidence"), true, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		in = normalizeToolInputArrays(in, "asset_ids", "evidence_refs", "traffic_refs")
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			Dimension                                    string            `json:"dimension"`
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
			EvidenceRefs                                 []string          `json:"evidence_refs"`
			Reproduction                                 *reproductionArg  `json:"reproduction"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(fmt.Sprintf("report_finding 的参数不是合法 JSON：%v。请检查引号与括号是否闭合，字符串里的双引号和换行需要转义；asset_ids/evidence_refs/traffic_refs 用数组，intent_id 用数字或数字字符串。", err)), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "已关闭，可在页面人工关联" note, which is what the caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		evidenceRefs, err := db.NormalizeEvidenceRefs(t.normalizeEvidenceRefPaths(a.EvidenceRefs))
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		for _, ref := range evidenceRefs {
			parsed, _ := db.ParseEvidenceRef(ref)
			if err := t.validateEvidenceRef(ctx, parsed); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// A confirmed finding needs reviewable evidence: non-empty command output,
		// validated evidence_refs, or real traffic bindings. Reject empty arrays/strings
		// or empty hints so a model claim cannot masquerade as a confirmed finding.
		if strings.TrimSpace(a.Evidence) == "" && len(refs) == 0 && len(evidenceRefs) == 0 {
			return actool.Errorf("report_finding 必须提供非空 evidence（命令输出/日志/复现步骤）、有效 traffic_refs（或含流量的 evidence_hint_id）或 evidence_refs；没有证据的推测用 record_fact 记 hypothesis 或 finding_candidate"), nil
		}
		// Auto-Triager gate (docs §4.4): a deterministic pre-check so a "login page
		// answered 200" or a bare version banner never reaches the graph as a
		// confirmed vuln, and so a text-only claim cannot prove a goal on its own.
		verdict := triageFinding(a.VulnClass, a.Summary, a.Evidence, "", evidenceRefs, len(refs))
		if verdict.Reject {
			return actool.Errorf("report_finding 被自动分诊拒绝：" + verdict.Reason), nil
		}
		intentID := pid(a.IntentID)
		routeID := int64(0)
		if intentID <= 0 && t.ownerNode > 0 {
			// Planner anchors to the origin fact; only a real intent is a valid
			// finding owner. Main-agent direct findings may have no intent at all.
			if n, err := t.ts.GetNode(t.ownerNode); err == nil && n != nil && n.Kind == db.KindIntent {
				intentID = t.ownerNode
			}
		}
		if intentID > 0 {
			if n, err := t.ts.GetNode(intentID); err == nil && n != nil {
				routeID = db.ParseIntentRoute(n).RouteID
			}
		}
		// 标题缺省时依次回退到摘要首行与漏洞类别，保证入库标题永不为空串。
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = oneLineRunes(strings.TrimSpace(a.Summary), 80)
		}
		if name == "" {
			name = strings.TrimSpace(a.VulnClass)
		}
		assetIDs := appendUniqueInt64(nil, pidList(a.AssetIDs)...)
		// 资产与探索节点使用独立的 id 空间：先确认每个 asset_id 真实存在，避免
		// exploration_anchors 的外键约束把整条漏洞记录一起回滚。
		if t.as != nil && len(assetIDs) > 0 {
			found, err := t.as.GetByIDs(assetIDs)
			if err != nil {
				return actool.Errorf("校验受影响资产失败：" + err.Error()), nil
			}
			seen := make(map[int64]bool, len(found))
			for _, ast := range found {
				seen[ast.ID] = true
			}
			for _, aid := range assetIDs {
				if !seen[aid] {
					return actool.Errorf(fmt.Sprintf("asset_id %d 不存在于资产表（资产与探索节点使用独立的 id 空间，请通过 list_assets 确认有效资产 id）", aid)), nil
				}
			}
		}
		assetIDs, correctedAssets := t.reconcileFindingAssetIDs(a.Summary, a.Evidence, assetIDs)
		reproduction := a.Reproduction.reproduction()
		if err := t.validateReproductionRefs(ctx, reproduction); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		t.resolveReproductionEvidence(reproduction)
		if t.requireReproduction && (strings.EqualFold(a.Severity, "high") || strings.EqualFold(a.Severity, "critical")) &&
			(reproduction == nil || reproduction.Status() != db.ReproductionComplete) {
			return actool.Errorf("真实任务的高危或严重发现需要可复现步骤：至少一步包含请求、响应、预期结果和证明"), nil
		}
		runInfo := RunInfoFrom(ctx)
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: intentID, VulnClass: a.VulnClass, Name: name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: assetIDs, EvidenceRefs: evidenceRefs, Reproduction: reproduction, RouteID: routeID, RunID: runInfo.RunID, TriageState: verdict.State, Dimension: NormalizeDimension(a.Dimension)}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if verdict.State == TriageVerifying && FindingEvidenceHook != nil {
			// 后台核验：把"仅文字证据"的发现交给宿主异步复核绑定流量/带外回调，
			// 复核通过才提升为 confirmed。不阻塞本次工具调用，也不让模型自证。
			go FindingEvidenceHook(t.taskID, t.ts.ID(), recorded.FindingID, evidenceRefs)
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus    string                  `json:"evidence_status"`
			EvidenceNote      string                  `json:"evidence_note,omitempty"`
			TriageState       string                  `json:"triage_state"`
			TriageNote        string                  `json:"triage_note,omitempty"`
			CorrectedAssetIDs []int64                 `json:"corrected_asset_ids,omitempty"`
			ImpactLevel       string                  `json:"impact_level"`
			Score             int                     `json:"score"`
			SrcReady          bool                    `json:"src_ready"`
			Missing           []string                `json:"missing"`
			Followup          *FindingFollowupReceipt `json:"followup,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound", TriageState: verdict.State, TriageNote: verdict.Reason}
		impact := assessImpact(impactInput{
			Summary: a.Summary, Evidence: a.Evidence, EvidenceRefs: evidenceRefs,
		})
		result.ImpactLevel = impact.ImpactLevel
		result.Score = impact.Score
		result.SrcReady = impact.SrcReady
		result.Missing = impact.Missing
		result.Followup = t.addressFindingFollowup(ctx, input, recorded, verdict.State, impact.ImpactLevel)
		if correctedAssets {
			result.CorrectedAssetIDs = assetIDs
		}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string            `json:"summary"`
	FactType   string            `json:"fact_type"`
	Detail     string            `json:"detail"`
	TargetHost string            `json:"target_host"`
	Evidence   string            `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`

	EvidenceRefs      []string          `json:"evidence_refs"`
	SourceActivityIDs []json.RawMessage `json:"source_activity_ids"`
	ObservationIDs    []json.RawMessage `json:"observation_ids"`
	ClaimIDs          []json.RawMessage `json:"claim_ids"`
	HypothesisIDs     []json.RawMessage `json:"hypothesis_ids"`
	ValidationActions []string          `json:"validation_actions"`
	ValidationState   string            `json:"validation_state"`
	State             string            `json:"state"`
	ObservedAt        string            `json:"observed_at"`
	ValidUntil        string            `json:"valid_until"`
	// ObservationContext pins one judgment to the target/object/identity/channel/
	// instance/action that produced it. Without it, a later environment change
	// cannot tell which observations are still valid.
	Object            string            `json:"object"`
	Identity          string            `json:"identity"`
	Channel           string            `json:"channel"`
	Instance          string            `json:"instance"`
	Action            string            `json:"action"`
	Result            string            `json:"result"`
	ResultKind        string            `json:"result_kind"`
	InvalidatesIDs    []json.RawMessage `json:"invalidates_ids"`
	Sensitivity       string            `json:"sensitivity"`
	InheritancePolicy string            `json:"inheritance_policy"`
	Alternatives      []string          `json:"alternatives_rejected"`
	NextActions       []string          `json:"next_actions"`
	ProgressEvent     string            `json:"progress_event"`
	// NeedHuman marks a fact as the run's hand-off to a human: the worker is blocked
	// on something only a person can supply. The engine reads it after the run and
	// parks the intent in `paused` rather than settling it as done.
	NeedHuman bool `json:"need_human"`
	// System marks a fact written by the runtime rather than the model. Internal
	// hand-off facts may lack target evidence because the refusal itself is the
	// observation; the field is never accepted from tool JSON.
	System           bool            `json:"-"`
	NextIntentID     json.RawMessage `json:"next_intent_id"`
	CheckpointFactID json.RawMessage `json:"checkpoint_fact_id"`
	// CredentialCandidates carries secrets for one controlled write path only:
	// record_fact. Each candidate is verified verbatim against its source activity
	// and encrypted before the node payload is stored; the plaintext is replaced by
	// credential:<id> in the fact text.
	CredentialCandidates []credentialCandidate `json:"credential_candidates"`
}

type credentialCandidate struct {
	SourceActivityID int64  `json:"source_activity_id"`
	SourceRef        string `json:"source_ref"`
	Username         string `json:"username"`
	Secret           string `json:"secret"`
	Endpoint         string `json:"endpoint"`
	Protocol         string `json:"protocol"`
	Role             string `json:"role"`
	Kind             string `json:"kind"`
}

// recordOneFact validates the information type and writes one fact node with its
// intent→yields edge in the same transaction. defaultIntent is the batch default.
func (t *ToolSet) recordOneFact(ctx context.Context, it factItem, defaultIntent int64) (int64, []int64, error) {
	credRefs, err := t.captureFactCredentialCandidates(ctx, &it)
	if err != nil {
		return 0, nil, err
	}
	t.pendingCredentialRefs = append(t.pendingCredentialRefs, credRefs...)
	payload, intent, err := t.normalizeFactInput(ctx, it, defaultIntent)
	if err != nil {
		return 0, nil, err
	}
	// a fact is its OWN node kind (distinct from a vuln finding). The edge and
	// anchors commit with the node so a lineage write can never be silently lost.
	id, err := t.ts.AddNodeLinked(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs), intent, db.RelYields)
	if err != nil {
		return 0, nil, err
	}
	var invalidated []int64
	if ids := pidList(it.InvalidatesIDs); len(ids) > 0 {
		invalidated, err = t.ts.MarkNodesNeedsReview(ids,
			"被新事实 #"+strconv.FormatInt(id, 10)+" 标记为矛盾或失效", id)
		if err != nil {
			return id, nil, fmt.Errorf("失效标记写入失败（事实 #%d 已写入）：%w", id, err)
		}
	}
	if err := t.applyTargetClosure(payload, id); err != nil {
		log.Printf("[target-closure] task_id=%d node_id=%d: %v", t.taskID, id, err)
		return id, invalidated, fmt.Errorf("目标收口状态写入失败（事实 #%d 已写入）：%w", id, err)
	}
	t.writes.Facts++
	// A need_human fact is the run's hand-off: the engine parks the intent in paused
	// after this report so the execution slot frees up for other lanes.
	if it.NeedHuman {
		t.writes.HumanNeeded = true
	}
	return id, invalidated, nil
}

// applyTargetClosure 在事实节点落库后执行目标收口/重开副作用，事实写入失败时不改收口状态。
func (t *ToolSet) applyTargetClosure(payload map[string]any, triggerNodeID int64) error {
	event, _ := payload["progress_event"].(string)
	host, _ := payload["target_host"].(string)
	switch event {
	case "target_closed":
		if t.ts == nil || t.taskID <= 0 || host == "" {
			return fmt.Errorf("记录目标收口需要任务上下文与 target_host")
		}
		reason, _ := payload["summary"].(string)
		if err := t.ts.CloseTarget(t.taskID, host, strings.TrimSpace(reason)); err != nil {
			return err
		}
		// Closing a target changes the state every prior judgment about it was
		// conditioned on. Keep the observations, but require an explicit re-check
		// before any of them can support a new plan.
		if _, err := t.ts.MarkObservationsNeedsReview(db.ObservationContext{Target: host},
			"目标已收口："+strings.TrimSpace(reason), triggerNodeID); err != nil {
			return fmt.Errorf("目标观察标记待复核失败：%w", err)
		}
		return nil
	case "target_reopened":
		if t.ts == nil || t.taskID <= 0 || host == "" {
			return fmt.Errorf("记录目标重开需要任务上下文与 target_host")
		}
		return t.ts.ReopenTarget(t.taskID, host)
	default:
		return nil
	}
}

// captureFactCredentialCandidates verifies, encrypts and redacts every structured
// candidate before the fact is serialized. A candidate whose secret does not
// appear verbatim in its source activity is rejected as a whole; plaintext never
// reaches task_credentials, the node payload or the tool result.
func (t *ToolSet) captureFactCredentialCandidates(ctx context.Context, it *factItem) ([]int64, error) {
	if len(it.CredentialCandidates) == 0 {
		return nil, nil
	}
	if t.creds == nil || t.taskID <= 0 {
		return nil, fmt.Errorf("credential_candidates 需要任务凭据服务；当前运行未配置")
	}
	var refs []int64
	for _, c := range it.CredentialCandidates {
		secret := strings.TrimSpace(c.Secret)
		if secret == "" {
			return nil, fmt.Errorf("credential_candidates 的 secret 不能为空")
		}
		activityID := c.SourceActivityID
		if activityID <= 0 && strings.HasPrefix(strings.TrimSpace(c.SourceRef), "activity:") {
			if n, err := parseRefInt(strings.TrimPrefix(strings.TrimSpace(c.SourceRef), "activity:")); err == nil {
				activityID = n
			}
		}
		if activityID <= 0 {
			return nil, fmt.Errorf("credential_candidates 必须带 source_activity_id 或 source_ref=activity:<id>")
		}
		activities, err := t.ts.ActivitiesByIDs([]int64{activityID})
		if err != nil || len(activities) == 0 {
			return nil, fmt.Errorf("凭据候选来源活动 %d 不可读，已拒绝整条候选", activityID)
		}
		verifyValues := []string{secret}
		if strings.TrimSpace(c.Username) != "" {
			verifyValues = append([]string{c.Username}, verifyValues...)
		}
		if !db.VerifyCredentialInSourceText(activities[0].Detail, verifyValues...) {
			return nil, fmt.Errorf("凭据候选未在活动 %d 的原文中逐字出现，已拒绝整条候选", activityID)
		}
		role := strings.TrimSpace(c.Role)
		if role == "" {
			role = "unknown"
		}
		kind := strings.TrimSpace(c.Kind)
		if kind == "" {
			kind = "password"
		}
		sourceActivity := activityID
		sourceAsset := t.credentialSourceAsset(activities[0], c.Endpoint)
		cred, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
			Role: role, Kind: kind, Username: strings.TrimSpace(c.Username),
			Endpoint: strings.TrimSpace(c.Endpoint), Protocol: strings.TrimSpace(c.Protocol),
			SourceActivityID: &sourceActivity, SourceAssetID: sourceAsset, Health: "unknown",
		}, secret)
		if err != nil {
			return nil, fmt.Errorf("凭据候选入库失败：%w", err)
		}
		ref := "credential:" + itoa64(cred.ID)
		it.Summary = strings.ReplaceAll(it.Summary, secret, ref)
		it.Detail = strings.ReplaceAll(it.Detail, secret, ref)
		it.Evidence = strings.ReplaceAll(it.Evidence, secret, ref)
		for i := range it.NextActions {
			it.NextActions[i] = strings.ReplaceAll(it.NextActions[i], secret, ref)
		}
		refs = append(refs, cred.ID)
	}
	it.CredentialCandidates = nil
	return refs, nil
}

// findingLedgerReminder 在 record_fact 已写入漏洞验证进展、但本运行尚未调用
// report_finding 时追加，避免"验证成果只存在于事实流、正式漏洞台账没有收录"。
const findingLedgerReminder = "提醒：本次运行记录了漏洞验证进展，尚未调用 report_finding 登记正式漏洞。若已拿到可复现的真实命令输出或流量证据，请立即调用 report_finding 入账，否则正式漏洞台账不会收录该成果。"

// credentialCaptureReminder 在 record_fact 写入 credential_obtained、但本运行尚未
// 登记凭据时追加，避免凭据只留在文本里、账本与验证矩阵无法复用。
const credentialCaptureReminder = "提醒：本次记录了 credential_obtained，但尚未登记凭据账本。请立即调用 credential_add（role/kind 必填，username/endpoint/protocol 尽量填）；来源可省略，会按本意图最近步骤与产物逐字核对后加密入库。"

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpToolRaw("record_fact", "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。fact_type 可省略，默认 observation（环境观察）；也可选 claim（带证据的归纳）/ hypothesis（待验证假设）/ finding_candidate（待确认漏洞）。\n"+
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条；summary=总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条 observation {summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=..'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n"+
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n"+
		"⚠️只写你在工具输出里【真实看到】的结论，不要脑补。observation/claim/hypothesis 必须带可回查来源：省略 source_activity_ids/evidence_refs 时，系统会自动挂本次意图最近一条 tool_result；要精确引用某一步就传 source_activity_ids（step_id）。evidence_refs 里流量用 traffic:<id>，文件用 artifact:<path>。\n"+
		"  · evidence=一行关键证据（命令+最能证明的 1-2 行输出），**务必简洁**——细节放 detail。\n"+
		"  · confidence=observed（输出里直接看到）| inferred（据现象推断）。claim 必须标注。\n"+
		"  · hypothesis 的 state 用 open/supported/rejected/expired；finding_candidate 的 validation_state 只能是 pending/rejected，确认漏洞必须调用 report_finding。\n"+
		"  · **否定类结论**只陈述实际看到什么、手段是否穷尽；方向是否放弃由规划者综合全局定。",
		obj(map[string]any{
			"facts":               map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同下方顶层字段；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"fact_type":           map[string]any{"type": "string", "enum": []string{db.FactTypeObservation, db.FactTypeClaim, db.FactTypeHypothesis, db.FactTypeFindingCandidate}, "description": "可选，省略时按 observation 写入：observation | claim | hypothesis | finding_candidate"},
			"summary":             str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
			"intent_id":           idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
			"detail":              str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
			"evidence":            str("【一行】关键证据：命令 + 最能证明结论的一两行输出。务必简洁，不要粘大段输出（细节放 detail）。"),
			"evidence_refs":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可回查证据引用：traffic:<id> / artifact:<path> / activity:<id> / node:<id> / finding:<id> / oast:<id>（oast_poll 的回连记录）"},
			"source_activity_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "支撑本结论的执行步骤 id（get_worker_trace 的 step_id）；省略时自动挂最近一条 tool_result"},
			"observation_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "claim 引用的 observation 节点 id"},
			"claim_ids":           map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "hypothesis/finding_candidate 引用的 claim 节点 id"},
			"hypothesis_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "decision 引用的 hypothesis 节点 id"},
			"validation_actions":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "hypothesis 必填：至少一步可执行验证动作"},
			"alternatives_rejected": map[string]any{
				"type": "array", "items": map[string]any{"type": "string"},
				"description": "decision 可选：被放弃的替代方向/原因，避免后续重复评估同一条死路",
			},
			"state":              map[string]any{"type": "string", "enum": []string{"open", "supported", "rejected", "expired"}, "description": "hypothesis 的语义状态"},
			"validation_state":   map[string]any{"type": "string", "enum": []string{"pending", "rejected"}, "description": "finding_candidate 的验证状态；confirmed 只能走 report_finding"},
			"observed_at":        str("观察时间 RFC3339（省略=当前时间）"),
			"valid_until":        str("有效期 RFC3339（可选）"),
			"object":             str("观察对象（可选）：账号/订单/文件/接口对象等。与 target、identity、instance 一起构成该结论的适用条件"),
			"identity":           str("执行身份（可选）：anonymous、credential:<id>、用户名@域等；身份变化后旧结论不自动适用于新身份"),
			"channel":            str("执行通道（可选）：http/pivot/ssh/db/script/mcp/listener；与来源活动中的实际通道一致"),
			"instance":           str("目标或会话实例（可选）：容器/主机重建、跳板会话 epoch 等；跳板会话统一记为 pivot:<名称>@<epoch>，也可填 pivot:<名称> 或会话名，写入时按当前活动会话补全 epoch"),
			"action":             str("决定结论的动作参数摘要（可选）：METHOD /path、命令或操作名；不要粘贴秘密"),
			"result":             str("观察到的结果（可选）：状态码、认证结果、对象内容差异等；失败要写明失败类型"),
			"result_kind":        map[string]any{"type": "string", "enum": db.ObservationResultKinds, "description": "结构化结果类别（可选）：success/http_403/http_404/timeout/auth_rejected/not_found/network_error/other。403、404、超时和认证拒绝含义不同，不要用 result 文本代替"},
			"invalidates_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "被本条新观察判定为矛盾或失效的旧事实/漏洞 id（最多 50 个）；旧节点保留正文并标为待复核，依赖于它的结论一并待复核"},
			"sensitivity":        map[string]any{"type": "string", "enum": []string{"normal", "credential", "token", "secret", "internal_file", "user_data", "ephemeral_port", "task_auth"}, "description": "敏感性标签（可选）：凭据/token/内部文件/用户数据/临时端口等标上后默认不跨任务继承"},
			"inheritance_policy": map[string]any{"type": "string", "enum": []string{"auto", "inheritable", "local_only"}, "description": "跨任务继承策略（可选）：auto（默认按敏感性与类型判断）/ inheritable / local_only"},
			"next_actions":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "下一步动作（会写入 checkpoint）"},
			"progress_event":     map[string]any{"type": "string", "description": "可选进展事件：new_asset/new_claim/validated_weakness/privilege_change/lateral_progress/objective_milestone/finding_written/target_closed/target_reopened 等"},
			"target_host":        str("目标主机（观察可带端口；target_closed/target_reopened 事件省略时取 asset_ids 第一个资产的 IP/Domain/RootDomain）"),
			"need_human": map[string]any{"type": "boolean",
				"description": "遇到只有人才能过的卡点（图形验证码/短信扫码 MFA/SSO 登录态/高风险接口发包审批/特殊内网跳板）时设 true，并在 detail 写清卡在哪个 URL/步骤、需要人提供什么。本次运行结束后意图会进入 paused（让出执行槽），人填入凭据或给出一句指令后原会话直接接力继续。"},
			"next_intent_id":     idp("decision 选择的下一条意图 id"),
			"checkpoint_fact_id": idp("decision 引用的 checkpoint fact id"),
			"confidence":         str("observed（输出里直接看到）| inferred（据现象推断）。claim 必填。"),
			"asset_ids":          map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产"},
			"credential_candidates": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"source_activity_id": idp("秘密所在的执行步骤 id"),
						"source_ref":         str("来源引用，支持 activity:<id>"),
						"username":           str("登录用户名"),
						"secret":             str("逐字出现在来源活动中的秘密；入库后明文被替换为 credential:<id>"),
						"endpoint":           str("登录地址或目标端点"),
						"protocol":           str("协议：http/ssh/mysql/redis 等"),
						"role":               str("用途角色"),
						"kind":               str("类型：password/ssh_key/token/hash/totp/cookie"),
					},
					"required": []any{"secret"},
				},
				"description": "受控凭据入口：逐字核对来源后加密写入 task_credentials，节点正文与工具返回只保留 credential:<id>",
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			in = normalizeToolInputArrays(in,
				"facts", "asset_ids", "evidence_refs", "source_activity_ids",
				"observation_ids", "claim_ids", "hypothesis_ids", "invalidates_ids",
				"validation_actions", "next_actions", "credential_candidates")
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("record_fact 的参数不是合法 JSON：%v。请检查引号与括号是否闭合；facts/asset_ids/evidence_refs/source_activity_ids 等数组字段用数组，不要传字符串化的残缺片段。", err)), nil
			}
			if a.Facts != nil && len(a.Facts) == 0 {
				return actool.Errorf("facts 不能为空"), nil
			}
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认
			defaultFactType := strings.TrimSpace(a.factItem.FactType)
			for i := range items {
				if strings.TrimSpace(items[i].FactType) == "" {
					items[i].FactType = defaultFactType
				}
			}

			ids := make([]int64, len(items))
			invalidatedByIndex := make(map[int][]int64)
			t.pendingCredentialRefs = nil
			errs := map[string]string{}
			for i, it := range items {
				id, invalidated, err := t.recordOneFact(ctx, it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if len(invalidated) > 0 {
					invalidatedByIndex[i] = invalidated
				}
			}
			credRefs := t.pendingCredentialRefs

			// 本次成功写入的条目里已有漏洞验证进展，而本运行还没有正式漏洞入账时，
			// 提醒模型补调 report_finding（已入账的运行不再提醒）。
			ledgerReminder := false
			for i, it := range items {
				if ids[i] <= 0 {
					continue
				}
				switch strings.TrimSpace(it.ProgressEvent) {
				case "finding_written":
					ledgerReminder = true
				case "validated_weakness", "objective_milestone", "privilege_change":
					if strings.TrimSpace(it.Evidence) != "" || len(it.EvidenceRefs) > 0 {
						ledgerReminder = true
					}
				}
			}
			ledgerReminder = ledgerReminder && t.writes.Findings == 0
			credentialReminder := false
			for i, it := range items {
				if ids[i] > 0 && strings.TrimSpace(it.ProgressEvent) == "credential_obtained" {
					credentialReminder = true
				}
			}
			credentialReminder = credentialReminder && len(credRefs) == 0

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				text := fmt.Sprintf("fact recorded: %d", ids[0])
				if marked := invalidatedByIndex[0]; len(marked) > 0 {
					text += "\nreview_marked: " + joinInt64s(marked)
				}
				if len(credRefs) > 0 {
					text += "\ncredentials: " + credentialRefList(credRefs)
				}
				if ledgerReminder {
					text += "\n" + findingLedgerReminder
				}
				if credentialReminder {
					text += "\n" + credentialCaptureReminder
				}
				return actool.Text(text), nil
			}
			out := map[string]any{"ids": ids}
			if len(invalidatedByIndex) > 0 {
				marked := make(map[string][]int64, len(invalidatedByIndex))
				for i, ids := range invalidatedByIndex {
					marked[strconv.Itoa(i)] = ids
				}
				out["review_marked"] = marked
			}
			if len(credRefs) > 0 {
				out["credentials"] = credentialRefList(credRefs)
			}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if ledgerReminder {
				out["warning"] = findingLedgerReminder
			}
			if credentialReminder {
				out["credential_warning"] = credentialCaptureReminder
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string             `json:"text"`
	VulnClass string             `json:"vulnclass,omitempty"`
	Kind      string             `json:"kind,omitempty"`
	Criteria  []db.GoalCriterion `json:"criteria,omitempty"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind, err := db.NormalizeGoalKind(it.Kind)
	if err != nil {
		return 0, err
	}
	criteria, err := db.NormalizeGoalCriteria(it.Criteria)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	if kind != "" {
		payload["kind"] = kind
	}
	if len(criteria) > 0 {
		payload["criteria"] = criteria
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	criteriaSchema := map[string]any{
		"type":        "array",
		"description": "可选,仅复合目标填写:每条独立验收条目 {id,text};id 可省略,系统按顺序生成 c1、c2。必须来自用户明确提出的验收条件。",
		"items":       obj(map[string]any{"id": str("稳定条目 id,可省略"), "text": str("该条验收条件")}, "text"),
	}
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。\n"+
			"kind 可选:bounded(有界,默认按文本判断)或 open_ended(尽可能多/尽量多/越多越好/maximize/as many as possible)。\n"+
			"criteria 可选:仅当用户明确给出多个可分别验收的结果时逐条填写;不得臆造。复合目标证明时需用 prove_goal 的 criterion_id 逐条绑定证据。",
		obj(map[string]any{
			"goals": map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass/kind/criteria(可选)。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{
				"text":      str("一个独立可验证的最终目标"),
				"vulnclass": str("对应漏洞类(若明确),如 SQLi/IDOR"),
				"kind":      map[string]any{"type": "string", "enum": []string{db.GoalKindBounded, db.GoalKindOpenEnded}, "description": "目标类型;开放式目标不会因单次交付标记 met"},
				"criteria":  criteriaSchema,
			}, "text")},
			"text":      str("[单条] 一个独立可验证的最终目标"),
			"vulnclass": str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
			"kind":      map[string]any{"type": "string", "enum": []string{db.GoalKindBounded, db.GoalKindOpenEnded}, "description": "[单条] 可选目标类型"},
			"criteria":  criteriaSchema,
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids/traffic_refs）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[单条] 提示内容，如'重点挖认证后接口'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。",
		obj(map[string]any{"intent_id": idp("要终止的意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 发送终止信号", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
		obj(map[string]any{
			"intent_id": idp("要纠偏的意图 id（= work 句柄）"),
			"message":   str("给 worker 的纠偏指令，明确让它停止什么、转向什么"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message 必填"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// retryWorkTool reopens one blocked intent for another run. It deliberately
// excludes exhausted/stopped: those states can represent a Watchdog budget
// decision or a human stop, so only the UI rerun path may revive them.
func (t *ToolSet) retryWorkTool() actool.CoreTool {
	return t.writeExpTool("retry_work", "重开一条因外部模型或网络故障进入 blocked 的意图(work)，复用原转录和已写回产物继续执行。running/open/paused 不可重开；exhausted/stopped 需要人工在界面处理。",
		obj(map[string]any{"intent_id": idp("要重开的意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.retryWork == nil {
				return actool.Errorf("retry_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if node.State != "blocked" {
				return actool.Errorf(fmt.Sprintf("意图 #%d 当前状态为 %s，只有 blocked 可以自动重开；running 用 steer_work，open 可等待或 cancel_intent", id, node.State)), nil
			}
			msg, err := t.openIntentCapError(1)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if msg != "" {
				return actool.Errorf(msg), nil
			}
			queued, err := t.retryWork(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"intent_id": id, "state": "open", "queued": queued,
				"message": "意图已重开，worker 会复用原转录继续执行。",
			})
		})
}

// cancelIntentTool stops one queued intent owned by the Planner. It is a logical
// cancellation: the node, lineage and audit remain, and a human can still rerun it.
// Only open intents are eligible; running work uses steer_work or the terminate path.
func (t *ToolSet) cancelIntentTool() actool.CoreTool {
	return t.writeExpTool("cancel_intent", "取消一条排队中的 open 意图(work)：只修改状态为 stopped，保留节点、血缘和审计；不会停止运行中的 work。只能取消由 Planner 自己创建的 open 意图。",
		obj(map[string]any{
			"intent_id": idp("要取消的意图 id（= work 句柄）"),
			"reason":    str("取消原因，写明被新事实覆盖、方向过时或优先级过低等原因"),
		}, "intent_id", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Reason   string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if node.Origin != t.worker {
				return actool.Errorf(fmt.Sprintf("只能取消 Planner 自己创建的意图（当前来源 %q）", node.Origin)), nil
			}
			changed, err := t.ts.CompareAndSetIntentStateWithReason(id, "open", "stopped", "planner_cancelled: "+reason)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !changed {
				return actool.Errorf(fmt.Sprintf("意图 #%d 已不在 open 状态（可能刚被 worker 领取），未取消", id)), nil
			}
			return jsonResult(map[string]any{
				"intent_id": id, "state": "stopped",
				"reason": "planner_cancelled: " + reason,
			})
		})
}

// getWorkerOutput returns a work's final conclusion text by intent id. While the
// intent is still live, the same rows are only attempt-level output: return them
// as last_text with an explicit running state instead of presenting a retryable
// model_error as the work's final answer.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的输出。关联任务结果带 source_task_id/inherited=true 且只读。意图已结束(done/blocked/exhausted/stopped)时返回 final_text；仍 open/running 时返回 state、running=true 和 last_text；处于 paused（等待人工介入）时返回 running=false、paused=true 和 last_text；仅已结束时返回 final_text。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var lastResult, lastText *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					lastResult = &acts[i]
				case "text":
					lastText = &acts[i]
				}
			}
			activityText := func(pick *db.Activity) string {
				if pick == nil {
					return ""
				}
				detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
				if detail == "" {
					detail = pick.Summary
				}
				return detail
			}
			if !db.IsTerminalIntentState(intentNode.State) {
				pick := lastText
				if pick == nil {
					pick = lastResult
				}
				result := map[string]any{
					"intent_id": id, "state": intentNode.State,
					"running": true, "final": false,
					"last_text": activityText(pick),
					"notice":    "该意图仍在运行或排队，当前输出不是最终结论；实时状态用 graph_overview，执行过程用 get_worker_trace。",
				}
				// paused 不是执行中：意图已让出执行槽，等人工补充信息后恢复。
				if intentNode.State == "paused" {
					result["running"] = false
					result["paused"] = true
					result["notice"] = "该意图当前处于人工介入挂起状态（paused），未占用执行槽；人工在会话中补充信息后可继续，同目标免认证方向可另建独立路线。"
				}
				if pick != nil {
					result["summary"] = pick.Summary
					result["is_error"] = pick.IsError
				}
				result["worker_seconds"] = intentWorkerSeconds(intentNode)
				result["worker_runs"] = intentNode.WorkerRuns
				if intentNode.TerminalReason != "" {
					result["terminal_reason"] = intentNode.TerminalReason
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			pick := lastResult
			if pick == nil {
				pick = lastText
			}
			if pick == nil {
				empty := map[string]any{
					"intent_id": id, "state": intentNode.State, "final": true,
					"final_text": "（该 work 尚无任何输出）",
				}
				if intentNode.TerminalReason != "" {
					empty["terminal_reason"] = intentNode.TerminalReason
				}
				if intentNode.Inherited {
					return jsonResult(inheritedMap(empty, intentNode.SourceTaskID))
				}
				return jsonResult(empty)
			}
			result := map[string]any{
				"intent_id": id, "state": intentNode.State, "final": true,
				"final_text": activityText(pick),
				"summary":    pick.Summary, "is_error": pick.IsError,
				"worker_seconds": intentWorkerSeconds(intentNode),
				"worker_runs":    intentNode.WorkerRuns,
			}
			if intentNode.TerminalReason != "" {
				result["terminal_reason"] = intentNode.TerminalReason
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity, intentState string) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	provisional := !db.IsTerminalIntentState(intentState)
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if provisional && acts[i].Kind == "result" {
			step["provisional"] = true
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给终态结论）。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 5 个，多传只返回前 5 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Kind == "result" && !db.IsTerminalIntentState(intentNode.State) {
						step["provisional"] = true
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "state": intentNode.State, "steps": steps, "returned_step_ids": ids,
					"worker_seconds": intentWorkerSeconds(intentNode), "worker_runs": intentNode.WorkerRuns}
				if intentNode.TerminalReason != "" {
					result["terminal_reason"] = intentNode.TerminalReason
				}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "state": intentNode.State, "steps": traceSteps(acts, intentNode.State),
				"worker_seconds": intentWorkerSeconds(intentNode), "worker_runs": intentNode.WorkerRuns}
			if intentNode.TerminalReason != "" {
				result["terminal_reason"] = intentNode.TerminalReason
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			states := make(map[int64]string)
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Kind == "result" {
					state, ok := states[intent]
					if !ok {
						n, nodeErr := t.ts.GetNodeWithSources(intent)
						if nodeErr != nil {
							return actool.Errorf(nodeErr.Error()), nil
						}
						if n != nil {
							state = n.State
						}
						states[intent] = state
					}
					if !db.IsTerminalIntentState(state) {
						hit["provisional"] = true
					}
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// digestAssetLabels maps each digest id → short labels of the assets its members
// are anchored to. A digest covers members through RelCovers edges, so the assets
// come from those members' anchors (db.NodeAssets). Labels are the same compact
// identifier the asset tools print, capped so an overview never balloons.
func (t *ToolSet) digestAssetLabels(store *db.ExplorationStore, digestIDs []int64) map[int64][]string {
	out := map[int64][]string{}
	if store == nil || len(digestIDs) == 0 {
		return out
	}
	memberIDs := map[int64]int64{} // member → digest
	for _, did := range digestIDs {
		members, err := store.DigestMembers(did)
		if err != nil {
			continue
		}
		for _, m := range members {
			memberIDs[m] = did
		}
	}
	if len(memberIDs) == 0 {
		return out
	}
	ids := make([]int64, 0, len(memberIDs))
	for id := range memberIDs {
		ids = append(ids, id)
	}
	anchors, err := store.NodeAssets(ids)
	if err != nil {
		return out
	}
	// Resolve labels in one lookup when the asset store is wired; otherwise the id
	// alone still tells the planner which host region the digest covers.
	var byID map[int64]*db.Asset
	if t.as != nil {
		var all []int64
		for _, assetIDs := range anchors {
			all = append(all, assetIDs...)
		}
		if assets, err := t.as.GetByIDs(all); err == nil {
			byID = make(map[int64]*db.Asset, len(assets))
			for _, a := range assets {
				byID[a.ID] = a
			}
		}
	}
	const perDigestCap = 6
	for member, assetIDs := range anchors {
		did := memberIDs[member]
		for _, aid := range assetIDs {
			labels := out[did]
			if len(labels) >= perDigestCap {
				break
			}
			label := fmt.Sprintf("#%d", aid)
			if a := byID[aid]; a != nil {
				if l := assetShortLabel(a); l != "" {
					label = l
				}
			}
			out[did] = append(labels, label)
		}
	}
	return out
}

// assetShortLabel picks the most identifying field of an asset for a compact
// overview line: URL → domain → ip → app/service name. Empty when none is set.
func assetShortLabel(a *db.Asset) string {
	if a == nil {
		return ""
	}
	for _, v := range []string{a.URL, a.Domain, a.IP, a.AppName, a.ServiceName, a.RootDomain} {
		if s := strings.TrimSpace(v); s != "" {
			if len(s) > 120 {
				s = s[:120]
			}
			return s
		}
	}
	return ""
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.intentDependencies(),
		t.leaseStatusTool(),
		t.killWorkTool(), t.steerWorkTool(), t.retryWorkTool(), t.cancelIntentTool(),
		// report_finding：规划态势研判时若自身已确证漏洞，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		// coverage/capability ledger：规划时直接读"未验证高价值面"与"已持有/仍需要的能力"，
		// capability_path 按需回答当前就绪状态、传输状态、条件与候选关系。
		t.listCoverage(), t.listCapabilities(), t.capabilityPath(), t.duplicateAudit(),
		// 业务模型与假设：规划者需要读 application_models 并用 business_hypotheses
		// 生成 BOLA/BFLA/租户/状态机/竞态候选，而不是只派技术漏洞方向。
		t.applicationModelList(), t.businessHypotheses(),
		// http_request：轻量开局探测统一走带出站检查与流量录制的受控 HTTP 入口。
		WrapUntrustedTool(t.httpRequest(), "http_request"),
	}
}
