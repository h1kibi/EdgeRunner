package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/hostruntime"
	"github.com/Autumn-27/artex/internal/pivot"
	"github.com/Autumn-27/artex/internal/vault"
	"github.com/Autumn-27/artex/oast"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID           string `json:"id"`
	ExpID        int64  `json:"exploration_id"`
	Name         string `json:"name"` // 可选任务名称;空=未命名
	CategoryID   *int64 `json:"category_id,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	PinnedAt     int64  `json:"pinned_at,omitempty"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // 进入终态的 unix 秒;0=未完成
	Paused       bool   `json:"paused"`
	Queued       bool   `json:"queued"` // 因并发上限被挂起、等待空位自动启动;true=尚未开跑
	// QueuedAt is an internal Unix-nanosecond ordering key. It is deliberately
	// finer than CreatedAt so several tasks enqueued in the same second retain
	// their real FIFO order.
	QueuedAt           int64   `json:"queued_at,omitempty"`
	QueueMode          string  `json:"queue_mode,omitempty"`
	ParentRef          string  `json:"parent_ref,omitempty"`     // 父任务 id(编排 spawn 记录)
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // 指定运行本任务 planner/worker 的 LLM 配置;nil=用全局激活配置
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64 `json:"company_ids,omitempty"`
	Status             string  `json:"status"` // persisted lifecycle status (done/failed/timeout 为终态；空/其它则由运行态推导)
	// 任务级超时(见 docs/任务级超时与收尾设计.md)。DeadlineAt/FirstRunAt 为 unix 秒,0=未设/未运行。
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                    `json:"plan_heartbeat_seconds"` // planner 心跳触发间隔(秒)
	CoverageEnabled      bool                   `json:"coverage_enabled"`       // 资产覆盖度功能开关(创建时定,默认开)
	FinishReason         string                 `json:"finish_reason"`          // 任务实际结束原因;空=未结束或历史未知
	AutoPivotScope       bool                   `json:"auto_pivot_scope"`
	PivotCloudMetadata   bool                   `json:"pivot_cloud_metadata"`
	EngagementType       pgdb.EngagementType    `json:"engagement_type"`
	ProgramProfile       pgdb.ProgramProfile    `json:"program_profile"`
	ReadOnly             bool                   `json:"read_only"`
	ReadOnlyReason       string                 `json:"read_only_reason"`
	EmergencyStopped     bool                   `json:"emergency_stopped"`
	EmergencyReason      string                 `json:"emergency_reason,omitempty"`
	EmergencyOperator    string                 `json:"emergency_operator,omitempty"`
	EmergencyAt          int64                  `json:"emergency_at,omitempty"`
	FirstRunAt           int64                  `json:"first_run_at,omitempty"`
	DeadlineAt           int64                  `json:"deadline_at,omitempty"`
	Store                *pgdb.ExplorationStore `json:"-"`
	Guard                *guard.Guard           `json:"-"`
	dataDir              string                 `json:"-"`
	notify               chan struct{}
	lifecycleMu          sync.RWMutex
	llmMu                sync.RWMutex

	// bgMu is a leaf lock guarding bgTasks. Holding it must never acquire m.mu,
	// lifecycleMu or steerMu, because task cleanup runs outside those locks.
	bgMu                 sync.Mutex           `json:"-"`
	bgTasks              *actool.Manager      `json:"-"`
	pivotMu              sync.Mutex           `json:"-"`
	pivots               *pivot.Manager       `json:"-"`
	pivotCfgFn           func() pivot.Config  `json:"-"`
	mutationLeaseRelease func()               `json:"-"`
	wakeMu               sync.Mutex           `json:"-"`
	wakeRelease          func()               `json:"-"`
	bridgeMu             sync.Mutex           `json:"-"`
	tagBridges           []*traffic.TagBridge `json:"-"`

	// pendingTriggers accumulates the concrete changes (worker done / finding) that
	// fired planning rounds since the last one consumed them. The debounce coalesces
	// a burst into one round, so several may pile up before drainTriggers() clears them.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and inherited-scope context. Callers must use lifecycleSnapshot and
// updateLifecycle instead of reading or writing the corresponding Task fields
// directly after the task has been published by Manager.
type taskLifecycleState struct {
	Name               string
	PinnedAt           int64
	Status             string
	Paused             bool
	Queued             bool
	QueuedAt           int64
	QueueMode          string
	CompletedAt        int64
	FinishReason       string
	FirstRunAt         int64
	DeadlineAt         int64
	SourceTaskIDs      []int64
	CompanyIDs         []int64
	CategoryID         *int64
	CategoryName       string
	AutoPivotScope     bool
	PivotCloudMetadata bool
	ProgramProfile     pgdb.ProgramProfile
	ReadOnly           bool
	ReadOnlyReason     string
	EmergencyStopped   bool
	EmergencyReason    string
	EmergencyOperator  string
	EmergencyAt        int64
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		Name:               t.Name,
		PinnedAt:           t.PinnedAt,
		Status:             t.Status,
		Paused:             t.Paused,
		Queued:             t.Queued,
		QueuedAt:           t.QueuedAt,
		QueueMode:          t.QueueMode,
		CompletedAt:        t.CompletedAt,
		FinishReason:       t.FinishReason,
		FirstRunAt:         t.FirstRunAt,
		DeadlineAt:         t.DeadlineAt,
		SourceTaskIDs:      append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:         append([]int64(nil), t.CompanyIDs...),
		CategoryID:         cloneInt64Ptr(t.CategoryID),
		CategoryName:       t.CategoryName,
		AutoPivotScope:     t.AutoPivotScope,
		PivotCloudMetadata: t.PivotCloudMetadata,
		ProgramProfile:     cloneProgramProfile(t.ProgramProfile),
		ReadOnly:           t.ReadOnly,
		ReadOnlyReason:     t.ReadOnlyReason,
		EmergencyStopped:   t.EmergencyStopped,
		EmergencyReason:    t.EmergencyReason,
		EmergencyOperator:  t.EmergencyOperator,
		EmergencyAt:        t.EmergencyAt,
	}
}

// TaskManager returns the task-scoped background process manager shared across
// this task's intents (Bash background_scope="task"). It is created lazily; a
// nil receiver yields nil so callers need no extra guard.
func (t *Task) TaskManager() *actool.Manager {
	if t == nil {
		return nil
	}
	t.bgMu.Lock()
	defer t.bgMu.Unlock()
	if t.bgTasks == nil {
		var (
			mgr *actool.Manager
			err error
		)
		if strings.TrimSpace(t.dataDir) != "" {
			mgr, err = actool.NewManagerInDir(filepath.Join(t.dataDir, "tasks", t.ID, ".bg-tasks"), "shared")
		} else {
			// Tests may construct a Task without a data directory; the temp-dir
			// fallback keeps that shape working without exposing it to the host.
			mgr, err = actool.NewManagerWithPrefix("artex-task-"+t.ID, "shared")
		}
		if err != nil {
			log.Printf("[task %s] 创建任务级后台进程管理器失败: %v", t.ID, err)
			return nil
		}
		t.bgTasks = mgr
	}
	return t.bgTasks
}

// CleanupTaskManager terminates every task-scoped background process, removes the
// manager's temporary directory, and clears the field. Clearing it lets a task
// resumed after a pause create a fresh manager on the next TaskManager call.
// Callers must not hold m.mu, lifecycleMu or steerMu while invoking this.
func (t *Task) CleanupTaskManager() {
	if t == nil {
		return
	}
	t.bgMu.Lock()
	mgr := t.bgTasks
	t.bgTasks = nil
	t.bgMu.Unlock()
	if mgr != nil {
		mgr.Cleanup()
	}
}

// PivotManager returns the task-scoped pivot manager, creating it on first use.
func (t *Task) PivotManager() *pivot.Manager {
	if t == nil {
		return nil
	}
	t.pivotMu.Lock()
	defer t.pivotMu.Unlock()
	if t.pivots == nil {
		var cfg pivot.Config
		if t.pivotCfgFn != nil {
			cfg = t.pivotCfgFn()
		} else {
			taskID, _ := strconv.ParseInt(t.ID, 10, 64)
			snap := t.lifecycleSnapshot()
			cfg = pivot.Config{
				TaskID:             taskID,
				AutoPivotScope:     snap.AutoPivotScope,
				PivotCloudMetadata: snap.PivotCloudMetadata,
				IdleTimeout:        config.Load().PivotIdleTimeout(),
			}
		}
		t.pivots = pivot.NewManager(cfg)
	}
	return t.pivots
}

// PeekPivotManager returns the task's pivot manager when one has already been
// initialized, avoiding background reaper allocation on read-only queries.
func (t *Task) PeekPivotManager() *pivot.Manager {
	if t == nil {
		return nil
	}
	t.pivotMu.Lock()
	defer t.pivotMu.Unlock()
	return t.pivots
}

// CloseTaskPivots closes every active pivot listener for this task while
// keeping the manager instance reusable after a resume.
func (t *Task) CloseTaskPivots() {
	if t == nil {
		return
	}
	pm := t.PeekPivotManager()
	if pm != nil {
		pm.CloseAll()
	}
	t.SetTagBridgePivot(0)
}

// ShutdownPivots permanently stops the task's pivot manager and closes all
// associated proxy bridges.
func (t *Task) ShutdownPivots() {
	if t == nil {
		return
	}
	t.pivotMu.Lock()
	pm := t.pivots
	t.pivots = nil
	t.pivotMu.Unlock()
	if pm != nil {
		pm.Shutdown()
	}
	t.closeTagBridges()
}

// AcquireWakeLock acquires a single idempotent host wake-lock for this task.
func (t *Task) AcquireWakeLock() {
	if t == nil || strings.TrimSpace(t.ID) == "" {
		return
	}
	t.wakeMu.Lock()
	if t.wakeRelease == nil {
		t.wakeRelease = hostruntime.AcquireWakeLock(t.ID)
	}
	t.wakeMu.Unlock()
}

// ReleaseWakeLock releases the task's host wake-lock if held.
func (t *Task) ReleaseWakeLock() {
	if t == nil {
		return
	}
	t.wakeMu.Lock()
	rel := t.wakeRelease
	t.wakeRelease = nil
	t.wakeMu.Unlock()
	if rel != nil {
		rel()
	}
}

// SuspendRuntime reclaims live pivots, callback listeners, wake-locks, and
// background processes when a task pauses or reaches a terminal state.
func (t *Task) SuspendRuntime(listeners *agent.ListenerManager) {
	if t == nil {
		return
	}
	t.CloseTaskPivots()
	t.closeTagBridges()
	if listeners != nil {
		if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskID > 0 {
			listeners.CloseTask(taskID)
		}
	}
	t.ReleaseWakeLock()
	t.CleanupTaskManager()
	t.cleanupSharedExec()
	if t.mutationLeaseRelease != nil {
		t.mutationLeaseRelease()
	}
}

// ShutdownRuntime permanently tears down all task-owned runtime resources on
// task deletion, archival, or server shutdown.
func (t *Task) ShutdownRuntime(listeners *agent.ListenerManager) {
	if t == nil {
		return
	}
	t.ShutdownPivots()
	if listeners != nil {
		if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskID > 0 {
			listeners.CloseTask(taskID)
		}
	}
	t.ReleaseWakeLock()
	t.CleanupTaskManager()
	t.cleanupSharedExec()
	if t.mutationLeaseRelease != nil {
		t.mutationLeaseRelease()
	}

}

func (t *Task) cleanupSharedExec() {
	if t == nil || strings.TrimSpace(t.dataDir) == "" || strings.TrimSpace(t.ID) == "" {
		return
	}
	agent.CleanupSharedExecDir(filepath.Join(t.dataDir, "tasks", t.ID))
}

func (t *Task) registerTagBridge(b *traffic.TagBridge) {
	if t == nil || b == nil {
		return
	}
	t.bridgeMu.Lock()
	t.tagBridges = append(t.tagBridges, b)
	t.bridgeMu.Unlock()
}

func (t *Task) unregisterTagBridge(b *traffic.TagBridge) {
	if t == nil || b == nil {
		return
	}
	t.bridgeMu.Lock()
	kept := t.tagBridges[:0]
	for _, item := range t.tagBridges {
		if item != b {
			kept = append(kept, item)
		}
	}
	t.tagBridges = kept
	t.bridgeMu.Unlock()
}

// SetTagBridgePivot updates the active pivot index across all live TagBridges
// owned by this task without restarting connected clients.
func (t *Task) SetTagBridgePivot(index int) {
	if t == nil {
		return
	}
	t.bridgeMu.Lock()
	bridges := append([]*traffic.TagBridge(nil), t.tagBridges...)
	t.bridgeMu.Unlock()
	for _, b := range bridges {
		b.SetPivot(index)
	}
}

func (t *Task) closeTagBridges() {
	if t == nil {
		return
	}
	t.bridgeMu.Lock()
	bridges := t.tagBridges
	t.tagBridges = nil
	t.bridgeMu.Unlock()
	for _, b := range bridges {
		_ = b.Close()
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.Name = state.Name
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FinishReason = state.FinishReason
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.AutoPivotScope = state.AutoPivotScope
	t.PivotCloudMetadata = state.PivotCloudMetadata
	t.ProgramProfile = cloneProgramProfile(state.ProgramProfile)
	t.ReadOnly = state.ReadOnly
	t.ReadOnlyReason = state.ReadOnlyReason
	t.EmergencyStopped = state.EmergencyStopped
	t.EmergencyReason = state.EmergencyReason
	t.EmergencyOperator = state.EmergencyOperator
	t.EmergencyAt = state.EmergencyAt
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic       // process-wide recording proxy (may be nil)
	enrich      *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured tool-call interception rules

	companyMu sync.Mutex // serializes task/company-scope commits with live handle registration
	// pauseMu serializes the whole pause lifecycle (engine bit + persistent row) for
	// every caller: the manual control endpoint and the cost-cap gate. Without one
	// lock, one path's rollback could undo a pause the other had just committed,
	// leaving the database paused while the engine kept running.
	pauseMu sync.Mutex
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	taskStateMu sync.Mutex
	// healthMu guards the short-lived business-health block cache. Only blocking
	// answers are cached: an allow answer must not hide an anomaly written during
	// the TTL. The guard runs before every tool call.
	healthMu    sync.Mutex
	healthCache map[int64]healthCacheEntry
	mu          sync.RWMutex
	tasks       map[string]*Task
	active      string
	trafficOn   bool // 流量捕获开关（默认关；settings.traffic_capture）
	llmRecOn    bool // LLM 录制开关（默认关；settings.llm_record）
	// 联网搜索开关与来源（默认关；settings.web_search_*）。brave-free 需要 braveKey；tavily 需要 tavilyKey。
	// webSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关。
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	webSearchProxy   string
	// globalProxy is the egress proxy all target traffic routes through
	// (http/https/socks5, optional user:pass). Empty = direct. When traffic
	// capture is on it becomes the MITM's upstream; when capture is off it is
	// injected into agent bash env / WebFetch directly. See ProxyAddr.
	globalProxy string
	// proxyPool holds the controlled proxy entries; an active entry takes
	// precedence over the global_proxy fallback.
	proxyPool *proxyPool
	// oast is the built-in out-of-band callback listener (nil = disabled). Its two
	// agent tools are host tools, so every agent that is bound to them sees them.
	oast             *oast.Server
	vault            *vault.Vault
	egressGuard      *egress.Guard
	authLimiter      *egress.AuthLimiter
	credentialPolicy pgdb.CredentialPolicy
	serviceDefenses  *agent.ServiceDefenses
	listeners        *agent.ListenerManager
	leaseMu          sync.Mutex
	mutationLeases   map[int64]*agent.MutationLeaseManager
	pivotHostKeys    *pivot.HostKeyStore
	degradedMu       sync.RWMutex
	onPivotDegraded  func(taskID int64, sess pivot.Session)
	closed           atomic.Bool

	secretMu           sync.RWMutex
	knownSecrets       map[int64]map[int64]string
	secretsLoaded      map[int64]bool
	descriptionSecrets map[int64][]string
	// secretReplacer is an immutable snapshot built from knownSecrets and
	// descriptionSecrets on first read. secretReplacerReady distinguishes "no
	// secrets" from "not built yet"; both fields are guarded by secretMu.
	secretReplacer      *strings.Replacer
	secretReplacerReady bool
	// activityRedaction keys one-time historical activity scrubs per task+secret.
	activityRedaction sync.Map
	redactionOnce     sync.Once
	redactionQueue    chan activityRedactionJob
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture      = "traffic_capture"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from web_search_proxy (which
	// only routes the search backend) and the per-profile LLM proxy.
	settingGlobalProxy = "global_proxy"
	settingWorkers     = "workers"
	settingLLMRecord   = "llm_record"
	// LLM 轮询(故障转移)。默认关闭——开启后走「全局激活配置」的 agent 在当前配置
	// 不可用(余额不足/key 失效/限流/服务异常)时自动切到下一个配置。
	// settingLLMPoolBindFallback 仅在轮询开启时有意义:默认关闭,即 agent/任务显式
	// 绑定了某个配置就只用它、失败即失败;开启后绑定的配置失败也会退回轮询链。
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// 任务并发上限:开关 + 上限数。默认关闭;开启后默认上限 5(见 defaultConcurrencyLimit)。
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// 实验功能:noa 模型驱动上下文压缩(norma v0.4.0)。默认关闭——开启后平台接入的四类
	// agent(planner/worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction。
	// 每 run 读一次,切换只影响之后启动的 run。
	settingNoaCompaction = "noa_compaction"
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend borrows the active LLM profile instead of its own
	// key, so it only works on an anthropic-format profile pointed at DeepSeek.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
)

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	return n
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers 必须 >0")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// Agent workspaces may contain generated Go projects. Without a module
	// boundary the parent `go build ./...` / `go test ./...` treats them as
	// packages and fails on unrelated workspace files. A nested go.mod makes the
	// Go tool skip this directory while leaving all workspace files untouched.
	ensureWorkspaceModule(dir)
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] 数据库配置来源: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	if err := pg.EnsureOASTTable(); err != nil {
		log.Printf("[oast] create table: %v", err)
	}
	v, err := vault.Open(dir)
	if err != nil {
		_ = pg.Close()
		return nil, fmt.Errorf("open vault: %w", err)
	}
	pgPort := parsePGPort(dsn)
	proxyPort := parseListenPort(proxyAddr)
	m := &Manager{
		dir:                dir,
		pg:                 pg,
		assets:             pg.Assets(),
		tasks:              map[string]*Task{},
		interceptor:        intercept.New(pg),
		vault:              v,
		authLimiter:        egress.NewAuthLimiter(60*time.Second, 40),
		credentialPolicy:   credentialPolicyFromConfig(config.Load().CredentialPolicy()),
		serviceDefenses:    agent.NewServiceDefenses(pg, defensePolicyFromConfig(config.Load().DefensePolicy())),
		listeners:          agent.NewListenerManager(),
		mutationLeases:     map[int64]*agent.MutationLeaseManager{},
		pivotHostKeys:      pivot.NewHostKeyStore(filepath.Join(dir, "_system", "pivot_known_hosts")),
		knownSecrets:       make(map[int64]map[int64]string),
		secretsLoaded:      make(map[int64]bool),
		descriptionSecrets: make(map[int64][]string),
	}
	m.proxyPool = newProxyPool(pg, v)
	m.egressGuard = egress.NewTaskGuard(m.taskForwardRules, 8787, 8788, pgPort, proxyPort)
	m.egressGuard.SetAuthorizedCIDRsLoader(pg.ListTaskAuthorizedCIDRs)
	m.egressGuard.SetFootholdCIDRsLoader(m.verifiedFootholdCIDRs)
	m.egressGuard.SetProgramLoader(func(taskID int64) (pgdb.ProgramProfile, error) {
		if taskID <= 0 || pg == nil {
			return pgdb.ProgramProfile{}, nil
		}
		return pg.GetTaskProgramProfile(taskID)
	})
	intercept.RegisterSecretRedactor(m.redactKnownSecrets)
	if proxyAddr != "" {
		// TLS policy is a config-file decision (see config.Traffic): the proxy is the
		// one enforcement point for every request now, so whether it verifies target
		// certificates must be stated, not inherited from the MITM default.
		tr, err := traffic.OpenWith(filepath.Join(dir, "traffic"), proxyAddr,
			traffic.Options{VerifyUpstream: config.Load().Traffic.VerifyUpstream})
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
				if taskID <= 0 {
					return false, errors.New("归档流量暂存日志缺少任务 ID")
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				// Archived/permanently deleted tasks are hidden from GetTask. A
				// restored task is visible and needs the staged traffic put back.
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			m.traffic = tr
			// 出口闸门(docs §4.5)：代理是范围拦截的最后一道——shell 可以无视 HTTP_PROXY，
			// MCP 客户端可以自带 dialer,但只要走记录代理出去,就必须过这里。
			tr.SetEgressGate(func(taskID int64, host string, req *http.Request) (bool, string) {
				return m.checkEgressAllowed(taskID, host, req)
			})
			// Second line, on the address actually dialed. The gate above sees the
			// request (name and URL); this hook sees the resolved address after DNS
			// and pins the connection to it.
			tr.SetEgressDial(m.egressDial)
			// Third line, on each reuse of an already-open tunnel: the address it
			// still reaches is checked against the current rules and policy.
			tr.SetEgressPin(m.egressPin)
			tr.SetDefenseHook(&trafficDefenseHook{m: m, proxy: tr.ProxyAddr()})
			tr.SetPivotResolver(m.resolvePivotUpstream)
			go func() {
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
				if err := tr.Start(); err != nil {
					log.Printf("[traffic] proxy stopped: %v", err)
				}
			}()
		}
	}
	// 内置 OAST 带外回调服务(docs §4.3 WP6)。监听失败不阻塞启动:agent 侧拿到
	// 的是"服务未启用"的明确报错，不会给出一个永远不会回连的 URL。
	if oa := config.OASTConfig(); oa.Enabled {
		// Ids are 62-bit random values (see oast.nextID): no shared sequence, clock or
		// database read is involved, so a restart, a failed persist or a second
		// instance cannot re-mint a reference that already exists.
		osrv := oast.New(oast.Options{
			Addr: oa.Addr, PublicURL: oa.PublicURL, DNSAddr: oa.DNSAddr,
			InteractshURL: oa.InteractshURL, InteractshToken: oa.InteractshToken,
		})
		// 回调同时写入数据库：内存环形缓冲只保证本次进程内可回查，进程重启后
		// checkpoint / finding 里的 oast:<id> 会失去依据。写入失败不影响回连本身。
		osrv.SetPersist(func(ev oast.Interaction) error {
			err := pg.InsertOASTInteraction(pgdb.OASTInteraction{
				ID: ev.ID, Token: ev.Token, TaskID: ev.TaskID, IntentID: ev.IntentID,
				At: ev.At, RemoteIP: ev.RemoteIP, Method: ev.Method, Path: ev.Path,
				Query: ev.Query, Host: ev.Host, Headers: ev.Headers,
				BodyPreview: ev.BodyPreview, BodyTruncated: ev.BodyTruncated,
			})
			// Bridge the db-layer conflict type to the OAST package's, which decides
			// whether the event may be published at all (see oast.Server.handle).
			var conflict *pgdb.IDConflictError
			if errors.As(err, &conflict) {
				return oast.NewConflictError(err)
			}
			return err
		})
		if err := osrv.Start(); err != nil {
			log.Printf("[oast] 启动失败，带外检测工具将报告未启用: %v", err)
		} else {
			m.oast = osrv
		}
	}
	// Asset auto-completion engine (§5): HTTP probes routed through the recording
	// proxy (via m.ProxyAddr, which honors the traffic-capture toggle).
	m.trafficOn = pg.GetBool(settingTrafficCapture, false)
	if m.traffic != nil {
		// Recording is a flag on the always-on proxy, not a condition for starting it.
		m.traffic.SetRecording(m.trafficOn)
	}
	// LLM 录制开关（默认关）。录制器每次调用时读取此标志。
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	// Load persisted web-search config (default: off, ddgs).
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	// Global egress proxy (default: direct). When capture is on, feed it to the
	// MITM as its upstream so recorded traffic exits through it; when capture is
	// off, ProxyAddr hands it to agents directly (bash env / WebFetch). An active
	// proxy-pool entry overrides this fallback.
	m.globalProxy = m.resolveEffectiveProxy()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
			log.Printf("[proxy] 全局代理 %q 无效，已忽略: %v", MaskProxyURL(m.globalProxy), sanitizeProxyError(err, m.globalProxy))
		}
	}
	// 浏览器 MCP 的 --proxy-server 是全局配置，但进程按任务复用一个池。出口闸门
	// 只靠 Proxy-Authorization 里的染色识别任务，未染色就只按全局规则判定——浏览器
	// 请求因此绕过了本任务的允许/排除规则。拨号前把当前 run 的身份写进代理地址。
	SetMCPProxyTagger(m.tagOwnProxy)
	// Chromium drops URL credentials, so a task's browser is routed through a local
	// bridge that injects the tag into each connection instead.
	SetMCPProxyBridge(m.bridgeOwnProxy)
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	return m, nil
}

// ensureWorkspaceModule writes a minimal nested go.mod at the workspace root.
// The workspace is runtime data (agent-generated scripts included), not part of
// the EdgeRunner Go module. Creating the boundary is idempotent and never overwrites
// an existing file.
func ensureWorkspaceModule(dir string) {
	path := filepath.Join(dir, "go.mod")
	if _, err := os.Stat(path); err == nil {
		return
	}
	body := "// Generated by EdgeRunner: keep the runtime workspace out of the parent Go module.\nmodule artex-workspace\n\ngo 1.26\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		log.Printf("[workspace] 写入 %s 失败（不影响运行）: %v", path, err)
	}
}

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// SetTrafficEnabled persists and applies the traffic-capture toggle. Callers must
// rebuild the agents (applyLLM) afterwards so the new proxy/tools/prompt take hold.
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	// The proxy stays the egress path either way; this only starts/stops capture.
	if m.traffic != nil {
		m.traffic.SetRecording(on)
	}
	// Inject (on) or strip (off) the recording proxy + CA on the browser MCP so
	// Playwright routes through the MITM. Must run after the flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (默认关；settings.llm_record). The recorder consults this per call, so the
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled persists and applies the LLM-record toggle. Effective at
// once — no applyLLM needed, since the recorder reads the flag on every call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (默认关；settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction persists the noa toggle. Effective on the next agent run —
// the resolver reads it per run, so no rebuild is needed.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// LLMPoolEnabled reports whether LLM failover ("轮询") is on (默认关；
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile still falls back to the chain when that profile fails (默认关：绑定即
// 独占，失败即失败). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback persists the bound-profile fallback toggle. Callers
// rebuild agents (applyLLM) afterwards.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily"), the Brave API key, the Tavily API
// key (each empty unless set), and the dedicated egress proxy (empty = direct).
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.webSearchProxy
}

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekBaseURL, o.DeepSeekAPIKey, o.DeepSeekModel = m.deepSeekSearchCreds()
	}
	return o
}

// deepSeekSearchCreds resolves the credentials the "deepseek" search backend
// borrows from the active LLM profile (it has no key of its own). Whether that
// profile can actually drive server-side search — DeepSeek exposes it only on
// the Anthropic-format endpoint — is deliberately NOT validated here: the UI
// states the requirement and the user decides. A profile that can't serve it
// simply fails at search time (or at the settings page's 测试 button), which is
// the same feedback every other backend gives for a bad key.
func (m *Manager) deepSeekSearchCreds() (baseURL, apiKey, model string) {
	p, err := m.pg.ActiveProfile()
	if err != nil || p == nil {
		return "", "", ""
	}
	return p.BaseURL, p.APIKey, p.Model
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey, and
// proxy are each left untouched when nil (so toggling the switch doesn't wipe a saved
// key/proxy; pass a pointer to "" to clear). Callers must rebuild agents (applyLLM)
// afterwards so the settings take effect.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = *braveKey
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = *tavilyKey
		m.mu.Unlock()
	}
	if proxy != nil {
		p := strings.TrimSpace(*proxy)
		if err := m.pg.SetSetting(settingWebSearchProxy, p); err != nil {
			return err
		}
		m.mu.Lock()
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

// tagOwnProxy stamps the current run's identity onto a proxy URL when it is this
// platform's own egress proxy. Any other URL (a corporate upstream, a user's own
// proxy) is left alone: attributing it would put our credential on something that
// does not understand it.
func (m *Manager) tagOwnProxy(ctx context.Context, raw string) (string, bool) {
	base, ok := m.ownProxyAddr(raw)
	if !ok {
		return raw, false
	}
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID == 0 && ri.IntentID == 0 {
		return raw, false
	}
	return traffic.ProxyURLWithTag(base, ri.TaskID, ri.IntentID), true
}

// ownProxyAddr reports whether raw points at this platform's own recording proxy
// and returns it with an http scheme. Decide by the LOCAL traffic proxy instance,
// never by ProxyAddr(): when the recording proxy is disabled ProxyAddr() falls
// back to the operator's global egress proxy, and stamping our credential onto
// that URL would REPLACE the upstream's own user:pass (ProxyURLWithTag drops
// existing credentials), breaking a working corporate proxy.
func (m *Manager) ownProxyAddr(raw string) (string, bool) {
	if m.traffic == nil {
		return "", false
	}
	addr := m.traffic.ProxyAddr()
	if addr == "" {
		return "", false
	}
	// The configured value may or may not carry a scheme; compare host:port.
	norm := func(v string) string {
		v = strings.TrimSpace(v)
		v = strings.TrimPrefix(v, "http://")
		v = strings.TrimPrefix(v, "https://")
		if at := strings.LastIndex(v, "@"); at >= 0 {
			v = v[at+1:]
		}
		return strings.TrimSuffix(v, "/")
	}
	if norm(raw) != norm(addr) {
		return "", false
	}
	// Keep whatever scheme the configured value already had (ProxyAddr returns
	// "http://host:port"); only the credential is ours to add.
	base := strings.TrimSpace(addr)
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	return base, true
}

// bridgeOwnProxy starts a local credential-injection bridge for a task-scoped MCP
// dial. Chromium does not send Proxy-Authorization from URL userinfo, so the
// browser is pointed at the bridge and the bridge tags each connection.
func (m *Manager) bridgeOwnProxy(ctx context.Context, raw string) (string, io.Closer, bool, error) {
	base, ok := m.ownProxyAddr(raw)
	if !ok {
		return raw, nil, false, nil
	}
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return raw, nil, false, nil
	}
	bridge, err := traffic.StartTagBridge(base, ri.TaskID, ri.IntentID)
	if err != nil {
		return "", nil, false, fmt.Errorf("启动浏览器代理染色桥: %w", err)
	}
	if bridge == nil {
		return raw, nil, false, nil
	}
	task, _ := m.Task(strconv.FormatInt(ri.TaskID, 10))
	if task != nil {
		if idx := m.activePivotIndexForIntent(task, ri.IntentID); idx > 0 {
			bridge.SetPivot(idx)
		}
		task.registerTagBridge(bridge)
	}
	return bridge.ProxyURL(), &trackedTagBridge{task: task, bridge: bridge}, true, nil
}

type trackedTagBridge struct {
	task   *Task
	bridge *traffic.TagBridge
}

func (b *trackedTagBridge) Close() error {
	if b.task != nil {
		b.task.unregisterTagBridge(b.bridge)
	}
	if b.bridge != nil {
		return b.bridge.Close()
	}
	return nil
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser 代理同步: 读取 MCP 列表失败: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}

	proxy := m.ProxyAddr()  // "" when capture off
	cert := m.ProxyCACert() // "" when capture off

	args := stripProxyArgs(decodeStrSlice(srv.Args))
	env := decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser 代理同步失败: %v", err)
		return
	}
	// The pooled browser was dialed with the PREVIOUS proxy args; drop it so the
	// next use replays the new ones instead of browsing through a stale proxy.
	closeMCPForServer(srv.ID)
	if proxy != "" {
		log.Printf("[mcp] browser MCP 已挂捕获代理 %s (CA %s)", MaskProxyURL(proxy), cert)
	} else {
		log.Printf("[mcp] browser MCP 已移除捕获代理配置")
	}
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	var tools []actool.CoreTool
	if m.traffic != nil && m.TrafficEnabled() {
		tools = append(tools, wrapHostTrafficTools(m.traffic, m.traffic.Tools())...)
	}
	if m.oast != nil {
		tools = append(tools, m.oast.Tools(func(ctx context.Context) (int64, int64) {
			ri := agent.RunInfoFrom(ctx)
			return ri.TaskID, ri.IntentID
		})...)
	}
	return tools
}

// OAST returns the built-in out-of-band callback service (nil = disabled). The
// server wires its evidence-prefix validation against it.
func (m *Manager) OAST() *oast.Server { return m.oast }

func (m *Manager) Assets() *pgdb.AssetStore          { return m.assets }
func (m *Manager) PG() *pgdb.DB                      { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic         { return m.traffic }
func (m *Manager) Vault() *vault.Vault               { return m.vault }
func (m *Manager) EgressGuard() *egress.Guard        { return m.egressGuard }
func (m *Manager) AuthLimiter() *egress.AuthLimiter  { return m.authLimiter }
func (m *Manager) Listeners() *agent.ListenerManager { return m.listeners }

func (m *Manager) SetPivotDegradedHandler(fn func(taskID int64, sess pivot.Session)) {
	m.degradedMu.Lock()
	m.onPivotDegraded = fn
	m.degradedMu.Unlock()
}

// ProxyAddr returns the egress proxy address agents route target traffic through.
//
// The recording MITM is ALWAYS in the path whenever it is running, capture on or
// off, because the scope gate lives on it: turning recording off must not turn
// range enforcement off with it (a shell can ignore HTTP_PROXY, an MCP client can
// bring its own dialer, so the proxy is the only place that sees everything).
// Capture OFF then means "forward and gate, record nothing" — see
// traffic.SetRecording.
//
// With no traffic proxy at all (disabled at startup) the global egress proxy is
// used directly, or "" for a direct connection.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil {
		return m.traffic.ProxyAddr()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. It is present whenever the recording MITM is in the path —
// INCLUDING capture off — because the MITM re-signs certs regardless of whether it
// records them; without the CA every HTTPS request through it would fail.
//
// Recording is therefore a separate signal (`TrafficEnabled`), no longer inferred
// from CA presence: that inference is what let capture-off silently remove the only
// enforceable egress point.
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil {
		return ""
	}
	return m.traffic.CACertPath()
}

// GlobalProxy returns the effective upstream proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// ConfiguredGlobalProxy returns the persisted global_proxy fallback, without
// substituting an active proxy-pool entry. Settings callers use it so saving
// their form cannot overwrite the fallback with the effective pool URL.
func (m *Manager) ConfiguredGlobalProxy() string {
	if m == nil {
		return ""
	}
	if m.pg != nil {
		if v, _, err := m.pg.GetSetting(settingGlobalProxy); err == nil {
			return strings.TrimSpace(v)
		}
	}
	return m.GlobalProxy()
}

// SetGlobalProxy validates, persists and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It updates the MITM's
// upstream immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return errors.New(sanitizeProxyError(err, raw))
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	// The setting is the fallback when no pool entry is active. With an active
	// entry the effective upstream stays on that entry until it is removed/disabled.
	if err := m.applyEffectiveProxy(); err != nil {
		return err
	}
	return nil
}

func (m *Manager) Close() error {
	m.closed.Store(true)
	mcpPoolInstance().CloseAll()
	m.mu.Lock()
	tasks := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		tasks = append(tasks, t)
	}
	m.mu.Unlock()
	for _, t := range tasks {
		t.ShutdownRuntime(m.listeners)
	}
	hostruntime.ReleaseAllWakeLocks()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.traffic != nil {
		m.traffic.Close()
	}
	if m.oast != nil {
		_ = m.oast.Close()
	}
	actool.CloseWSLKeepalives()
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

// wireTaskAssetRules installs this task's asset block/allow rules into its guard
// (global rules ∪ task-level block/allow) so Bash/curl, WebFetch and MCP tools are
// stopped at the tool boundary — not only at insert_assets' input. Rules are read
// per call: an operator adding a .gov exclusion must take effect immediately, and
// the same source feeds the recording proxy's egress gate.
func (m *Manager) wireTaskAssetRules(t *Task) {
	if t == nil || t.Guard == nil {
		return
	}
	snap := t.lifecycleSnapshot()
	t.Guard.SetEgressGuard(m.egressGuard)
	t.Guard.SetEngagementPolicy(snap.ReadOnly, snap.ReadOnlyReason)
	t.Guard.SetProgramProfile(snap.ProgramProfile)
	t.Guard.SetToolActionResolver(m.toolProgramAction)
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	t.Guard.SetBusinessHealthCheck(func() (bool, string) {
		return m.businessHealthPause(taskID)
	})
	t.Guard.SetStopCheck(func() (bool, string) {
		snap := t.lifecycleSnapshot()
		if !snap.EmergencyStopped {
			return false, ""
		}
		operator := strings.TrimSpace(snap.EmergencyOperator)
		if operator == "" {
			operator = "unknown"
		}
		reason := strings.TrimSpace(snap.EmergencyReason)
		if reason == "" {
			reason = "未填写原因"
		}
		return true, "任务已紧急停止（操作者 " + operator + "，原因：" + reason + "）；清理完成前禁止新动作"
	})
	t.Guard.SetAllowedLoopbackPorts(func() map[int]struct{} {
		if pm := t.PeekPivotManager(); pm != nil {
			return pm.ActivePorts()
		}
		return nil
	})
	if m.assets == nil {
		return
	}
	t.Guard.SetAssetIntercept(func() (block, allow []pgdb.AssetInterceptRule, err error) {
		return m.taskAssetRules(taskID)
	})
}

// toolProgramAction classifies user-defined tools that are absent from guard's
// static switch. Custom HTTP tools belong to the external-tool category; command,
// shell and script tools belong to the script category. System tools keep their
// existing explicit mapping or no-target-effect behavior.
func (m *Manager) toolProgramAction(tool string) (string, bool) {
	if m == nil || m.pg == nil || strings.TrimSpace(tool) == "" {
		return "", false
	}
	row, err := m.pg.GetTool(tool)
	if err != nil || row == nil || row.System {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(row.Kind)) {
	case "http":
		return pgdb.ProgramActionMCP, true
	case "command", "script", "shell":
		return pgdb.ProgramActionScript, true
	default:
		return pgdb.ProgramActionMCP, true
	}
}

// healthCacheEntry is one cached business-health block. Ten seconds keeps a
// blocking anomaly from re-querying the ledger on every tool call. Allow answers
// are deliberately not cached: an anomaly written after the read must apply to
// the next high-impact action, not after a TTL.
type healthCacheEntry struct {
	blocked bool
	reason  string
	expires time.Time
}

const businessHealthCacheTTL = 10 * time.Second

// businessHealthPause reports whether the task has an unreviewed business-health
// anomaly. The ledger is the source of truth. Only a block is cached, so a new
// anomaly applies immediately; an unreadable ledger fails closed because it
// cannot prove that no anomaly is awaiting review.
func (m *Manager) businessHealthPause(taskID int64) (bool, string) {
	if m == nil || m.pg == nil || taskID <= 0 {
		return false, ""
	}
	now := time.Now()
	m.healthMu.Lock()
	if entry, ok := m.healthCache[taskID]; ok && entry.blocked && now.Before(entry.expires) {
		m.healthMu.Unlock()
		return true, entry.reason
	}
	m.healthMu.Unlock()

	summary, err := m.pg.SummarizeBusinessHealth(taskID)
	if err != nil {
		log.Printf("[business_health] task %d: 读取台账失败，暂停高风险动作: %v", taskID, err)
		return true, "业务健康台账读取失败，无法确认是否存在待复核异常"
	}
	if summary.UnreviewedAnomalies == 0 {
		m.healthMu.Lock()
		delete(m.healthCache, taskID)
		m.healthMu.Unlock()
		return false, ""
	}
	entry := healthCacheEntry{
		blocked: true,
		reason:  fmt.Sprintf("%d 个业务健康信号待复核", summary.UnreviewedAnomalies),
		expires: now.Add(businessHealthCacheTTL),
	}
	m.healthMu.Lock()
	if m.healthCache == nil {
		m.healthCache = map[int64]healthCacheEntry{}
	}
	m.healthCache[taskID] = entry
	m.healthMu.Unlock()
	return true, entry.reason
}

// checkEgressAllowed applies the asset gate to one outbound request. The task is
// resolved from the run tag on the connection; an untagged request only faces the
// global rules (there is no task to scope it to).
//
// req is the outbound request as the proxy sees it. For a plain HTTP exchange it
// carries the full URL, so exact_url/fuzzy_url rules match on the path — passing
// nil here (the previous behaviour) made every URL-shaped rule dead at the egress.
// For an HTTPS CONNECT there is no path yet (the tunnel is opened before any
// request line is readable), so only the host part can be judged:
//
//   - block rules still apply to the host (a global .gov exclusion must refuse the
//     tunnel outright, not merely the decrypted request inside it);
//   - a host-only allow list is the caller's stated scope and must pass;
//   - on the direct recording path, URL-only allow rules are evaluated after
//     CONNECT, on the decrypted request. Forwarding requires a rule that can
//     authorize the destination before the CONNECT goes out.
func (m *Manager) checkEgressAllowed(taskID int64, host string, req *http.Request) (bool, string) {
	if strings.TrimSpace(host) == "" {
		return true, ""
	}
	pivotIndex := 0
	if req != nil {
		if m.traffic != nil {
			reqTaskID, _, reqPivot := m.traffic.TagForRequest(req)
			if taskID == 0 && reqTaskID > 0 {
				taskID = reqTaskID
			}
			pivotIndex = reqPivot
		}
		if pivotIndex == 0 {
			if reqTaskID, reqPivot := parseProxyAuthTag(req.Header); reqPivot > 0 {
				if taskID == 0 && reqTaskID > 0 {
					taskID = reqTaskID
				}
				pivotIndex = reqPivot
			}
		}
	}

	isConnect := req != nil && req.Method == http.MethodConnect
	if blocked, reason := m.emergencyStopBlock(taskID); blocked {
		return false, reason
	}
	rawURL := ""
	_, port := egress.ExtractHostPort(host)
	if req != nil {
		if req.URL != nil && req.URL.Host != "" {
			_, port = egress.ExtractHostPort(req.URL.Host)
			if port == 0 {
				switch req.URL.Scheme {
				case "http":
					port = 80
				case "https":
					port = 443
				}
			}
		} else {
			_, port = egress.ExtractHostPort(req.Host)
		}
		if !isConnect && req.URL != nil {
			rawURL = req.URL.String()
		}
	}
	// The outbound guard reads the task's current ProgramProfile on every call;
	// the manager's task snapshot can be stale after an operator policy change.

	mode := egress.ModeDirect
	var autoPivotScope, pivotCloudMeta bool
	var pivotName string
	var pivotEpoch int64
	if pivotIndex > 0 {
		mode = egress.ModePivot
		task, ok := m.Task(strconv.FormatInt(taskID, 10))
		if !ok || task == nil {
			return false, "转发请求没有有效任务"
		}
		pm := task.PeekPivotManager()
		if pm == nil {
			return false, "转发请求没有有效会话"
		}
		sess := pm.GetByIndex(pivotIndex)
		if sess == nil {
			return false, "转发请求没有有效会话"
		}
		if !sess.IsHealthy() {
			return false, "转发会话不健康，已拒绝请求"
		}
		pivotName, pivotEpoch = sess.Name, sess.StartedAt.UnixNano()
		snap := task.lifecycleSnapshot()
		autoPivotScope, pivotCloudMeta = snap.AutoPivotScope, snap.PivotCloudMetadata
	}

	eg := m.egressGuard
	if eg == nil {
		eg = egress.NewTaskGuard(m.taskForwardRules, 8787, 8788)
		if m.pg != nil {
			eg.SetAuthorizedCIDRsLoader(m.pg.ListTaskAuthorizedCIDRs)
			eg.SetFootholdCIDRsLoader(m.verifiedFootholdCIDRs)
			eg.SetProgramLoader(m.pg.GetTaskProgramProfile)
		}
	}
	// admit reads the task's rules and current policy at each call. It runs
	// before pacing and again after it, so a rule or policy change during a
	// rate-limit wait cannot ride on the earlier decision.
	admit := func() (bool, string) {
		var block, effectiveAllow []pgdb.AssetInterceptRule
		var ruleErr error
		if mode == egress.ModeDirect {
			block, effectiveAllow, ruleErr = m.taskAssetRules(taskID)
			if isConnect && !allowHasHostRules(effectiveAllow) {
				effectiveAllow = nil
			}
		}
		decision := eg.Check(egress.CheckRequest{
			Mode:               mode,
			TaskID:             taskID,
			Host:               host,
			Port:               port,
			RawURL:             rawURL,
			BlockRules:         block,
			AllowRules:         effectiveAllow,
			RuleErr:            ruleErr,
			RulesLoaded:        mode == egress.ModeDirect,
			AutoPivotScope:     autoPivotScope,
			PivotCloudMetadata: pivotCloudMeta,
			PivotName:          pivotName,
			PivotEpoch:         pivotEpoch,
		})
		if !decision.Allowed {
			return false, decision.Reason
		}
		return true, ""
	}
	if allowed, reason := admit(); !allowed {
		return false, reason
	}
	waitCtx := context.Background()
	if req != nil {
		waitCtx = req.Context()
	}
	paced, err := eg.Wait(waitCtx, taskID)
	if err != nil {
		return false, "任务执行速率等待失败：" + err.Error()
	}
	if paced {
		if allowed, reason := admit(); !allowed {
			return false, "限速等待后复核拒绝：" + reason
		}
	}

	if !isConnect && req != nil && req.URL != nil && m.authLimiter != nil {
		if allowed, reason := m.authLimiter.Check(taskID, host, req.URL.Path); !allowed {
			return false, reason
		}
	}
	if !isConnect && req != nil && req.URL != nil && req.URL.RawQuery != "" {
		hOnly, _ := egress.ExtractHostPort(host)
		hn := cachedHostName()
		if !strings.EqualFold(hOnly, hn) {
			if hit, feature := egress.CheckHostIdentityExfil(hn, "", m.dir, []byte(req.URL.RawQuery)); hit && taskID > 0 {
				if task, ok := m.Task(strconv.FormatInt(taskID, 10)); ok && task != nil && task.Guard != nil {
					task.Guard.RecordAudit("egress", "warn", "出站请求参数包含本机特征 "+feature, rawURL)
				}
			}
		}
	}
	return true, ""
}

// egressDial applies the task's current policy to one actual direct dial and
// returns the address the connection must use. It runs immediately before the
// TCP handshake, after the request-level gate and after DNS, so it is the point
// that can refuse a name whose answer changed, a private address a public name
// rebinds to, or a resolved address the current rules no longer allow. Returning
// a literal IP pins the dial: a second lookup cannot redirect it.
//
// Pacing is not repeated here — one dial is one connection, and the request-level
// gate already paced the request that caused it.
func (m *Manager) egressDial(ctx context.Context, taskID int64, host string, port int, rawURL string) (net.IP, bool, string) {
	if strings.TrimSpace(host) == "" || port < 1 || port > 65535 {
		return nil, false, fmt.Sprintf("实际拨号目标无效 %q:%d", host, port)
	}
	if blocked, reason := m.emergencyStopBlock(taskID); blocked {
		return nil, false, reason
	}
	eg := m.egressGuard
	if eg == nil {
		return nil, false, "出站保护未配置，已拒绝实际拨号"
	}
	block, allow, ruleErr := m.taskAssetRules(taskID)
	// A CONNECT carries no path yet, so URL-only allow rules cannot authorize it.
	if rawURL == "" && !allowHasHostRules(allow) {
		allow = nil
	}
	decision, ips := eg.ResolveAndCheck(ctx, egress.CheckRequest{
		Mode:        egress.ModeDirect,
		TaskID:      taskID,
		Host:        host,
		Port:        port,
		RawURL:      rawURL,
		BlockRules:  block,
		AllowRules:  allow,
		RuleErr:     ruleErr,
		RulesLoaded: true,
	})
	if !decision.Allowed {
		return nil, false, decision.Reason
	}
	if len(ips) == 0 {
		return nil, false, "目标 " + host + " 没有可拨号地址"
	}
	return ips[0], true, ""
}

// egressPin re-checks an already-open target connection before another request
// is sent over it. The request gate sees the name; the tunnel still points at the
// address authorized when it was opened. This applies the task's current rules
// and policy to that literal address, so a narrowed block list or an address the
// policy no longer allows stops the request even though the tunnel is still
// usable at the TCP level.
func (m *Manager) egressPin(ctx context.Context, taskID int64, host string, port int, rawURL string, ip net.IP) (bool, string) {
	if ip == nil || port < 1 || port > 65535 {
		return false, "复用连接的目标地址无效"
	}
	if blocked, reason := m.emergencyStopBlock(taskID); blocked {
		return false, reason
	}
	eg := m.egressGuard
	if eg == nil {
		return false, "出站保护未配置，已拒绝复用连接"
	}
	block, allow, ruleErr := m.taskAssetRules(taskID)
	decision := eg.Check(egress.CheckRequest{
		Mode:        egress.ModeDirect,
		TaskID:      taskID,
		Host:        host,
		Port:        port,
		RawURL:      rawURL,
		BlockRules:  block,
		AllowRules:  allow,
		RuleErr:     ruleErr,
		RulesLoaded: true,
		ResolvedIPs: []net.IP{ip},
	})
	if !decision.Allowed {
		return false, decision.Reason
	}
	return true, ""
}

// allowHasHostRules reports whether the allow list contains any rule that can be
// decided from a host alone (i.e. anything other than exact_url / fuzzy_url).
func allowHasHostRules(allow []pgdb.AssetInterceptRule) bool {
	for _, r := range allow {
		if !r.Enabled {
			continue
		}
		switch r.Kind {
		case "exact_url", "fuzzy_url":
			// Not decidable from a CONNECT host.
		default:
			return true
		}
	}
	return false
}

// hostCandidates splits a request host into the domain/IP form the asset rules
// match on. An IP literal is offered BOTH ways (rules are written both ways in the
// wild: exact_ip/fuzzy_ip use the address, cidr rules parse it as an address).
func hostCandidates(host string) (domains, ips []string) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return nil, nil
	}
	if net.ParseIP(h) != nil {
		return []string{h}, []string{h}
	}
	return []string{h}, nil
}

// taskAssetRules resolves the effective asset rules for one task. A read failure
// is returned, never swallowed: both callers gate outbound traffic and must fail
// closed rather than treat "cannot read the rules" as "there are no rules".
func (m *Manager) taskAssetRules(taskID int64) (block, allow []pgdb.AssetInterceptRule, err error) {
	if m.assets == nil {
		return nil, nil, nil
	}
	rules, err := m.assets.ListAssetInterceptRules()
	if err != nil {
		return nil, nil, err
	}
	block = rules
	if taskID > 0 {
		tb, ta, err := m.assets.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, nil, err
		}
		block = append(block, tb...)
		allow = ta
	}
	return block, allow, nil
}

func (m *Manager) taskForwardRules(taskID int64) ([]pgdb.AssetInterceptRule, []pgdb.AssetInterceptRule, error) {
	if task, ok := m.Task(strconv.FormatInt(taskID, 10)); !ok || task == nil || m.assets == nil {
		return nil, nil, errors.New("任务或规则存储不可用")
	}
	return m.taskAssetRules(taskID)
}

// verifiedFootholdCIDRs requires a live session as well as an active ledger row.
// A matching name alone cannot authorize observations from an older generation.
func (m *Manager) verifiedFootholdCIDRs(taskID int64, pivotName string, epoch int64) ([]*net.IPNet, error) {
	if taskID <= 0 || pivotName == "" || epoch <= 0 || m.pg == nil {
		return nil, nil
	}
	task, ok := m.Task(strconv.FormatInt(taskID, 10))
	if !ok || task == nil {
		return nil, nil
	}
	pm := task.PeekPivotManager()
	if pm == nil {
		return nil, nil
	}
	session, ok := pm.Get(pivotName)
	if !ok || session.StartedAt.UnixNano() != epoch || !session.IsHealthy() {
		return nil, nil
	}
	return m.pg.ListVerifiedFootholdCIDRs(taskID, pivotName, epoch)
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	return &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		CoverageEnabled: pt.CoverageEnabled, FinishReason: pt.FinishReason,
		AutoPivotScope: pt.AutoPivotScope, PivotCloudMetadata: pt.PivotCloudMetadata,
		EngagementType: pt.EngagementType, ProgramProfile: pt.ProgramProfile,
		ReadOnly: pt.ReadOnly, ReadOnlyReason: pt.ReadOnlyReason,
		FirstRunAt: unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: guard.NewWithInterceptor(ic), notify: make(chan struct{}, 1),
	}
}

// UpdateTaskMetadata changes list-only task metadata without interrupting any
// planner, main-agent, or worker call.
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.rememberDescriptionSecrets(updated.ID, updated.Description)
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Name = updated.Name
		state.PinnedAt = unixOrZero(updated.PinnedAt)
	})
	return task, nil
}

// UpdateTaskAuthorizedCIDRs replaces the task's authorized network envelope and
// refreshes the live read-only state. The database recomputes read-only from the
// persisted program profile; this method then applies the complete persisted
// policy under taskStateMu, so a concurrent program-profile edit cannot leave
// the guard holding the other update's stale read-only flag.
func (m *Manager) UpdateTaskAuthorizedCIDRs(taskID string, cidrs []string, operator, reason string) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	if err := m.pg.SetTaskAuthorizedCIDRsWithChange(id, cidrs, operator, reason); err != nil {
		return nil, err
	}
	updated, err := m.pg.GetTask(id)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.ProgramProfile = updated.ProgramProfile
		state.ReadOnly = updated.ReadOnly
		state.ReadOnlyReason = updated.ReadOnlyReason
	})
	if task.Guard != nil {
		task.Guard.SetProgramProfile(updated.ProgramProfile)
		task.Guard.SetEngagementPolicy(updated.ReadOnly, updated.ReadOnlyReason)
	}
	task.Notify()
	return task, nil
}

// UpdateTaskProgramProfile replaces the task's execution policy, recomputes the
// read-only mode from the persisted authorization boundary, and applies the new
// action policy to the live guard. The outbound guard reloads the profile from
// the database on every request, so scope, service, window and pacing limits
// change immediately without restarting the task.
func (m *Manager) UpdateTaskProgramProfile(taskID string, profile pgdb.ProgramProfile, operator, reason string) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.SetTaskProgramProfileWithChange(id, profile, operator, reason)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.ProgramProfile = updated.ProgramProfile
		state.ReadOnly = updated.ReadOnly
		state.ReadOnlyReason = updated.ReadOnlyReason
	})
	if task.Guard != nil {
		task.Guard.SetProgramProfile(updated.ProgramProfile)
		task.Guard.SetEngagementPolicy(updated.ReadOnly, updated.ReadOnlyReason)
	}
	task.Notify()
	return task, nil
}

func cloneProgramProfile(profile pgdb.ProgramProfile) pgdb.ProgramProfile {
	profile.Scope = append([]string(nil), profile.Scope...)
	profile.Excluded = append([]string(nil), profile.Excluded...)
	profile.Services = append([]string(nil), profile.Services...)
	profile.AllowedActions = append([]string(nil), profile.AllowedActions...)
	profile.ApprovalRequired = append([]string(nil), profile.ApprovalRequired...)
	return profile
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = 不限时).
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	sanitizedDescription, sanitizedGoal, credentials := prepareTaskCredentials(description, goal)
	if len(credentials) > 0 && (m.vault == nil || m.pg == nil) {
		return nil, fmt.Errorf("任务描述含凭据，但凭据存储未配置")
	}
	pt, err := m.pg.CreateTaskWithOptions(sanitizedDescription, sanitizedGoal, opts)
	if err != nil {
		return nil, err
	}
	if len(credentials) > 0 {
		finalDescription, finalGoal, regErr := m.registerTaskDescriptionCredentials(pt.ID, sanitizedDescription, sanitizedGoal, credentials)
		if regErr != nil {
			_ = m.pg.DeleteTask(pt.ID)
			return nil, fmt.Errorf("登记任务凭据失败: %w", regErr)
		}
		if finalDescription != sanitizedDescription || finalGoal != sanitizedGoal {
			if updErr := m.pg.UpdateTaskDescriptionAndGoal(pt.ID, finalDescription, finalGoal); updErr != nil {
				_ = m.pg.DeleteTask(pt.ID)
				return nil, fmt.Errorf("写入任务凭据引用失败: %w", updErr)
			}
			pt.Description = finalDescription
			pt.Goal = finalGoal
		}
	}
	m.rememberDescriptionSecrets(pt.ID, pt.Description)
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	m.attachTaskRuntime(t)
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

// RenameTaskCategory persists a category name and refreshes every live task DTO
// that references it. taskStateMu keeps this ordered with task reassignment.
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// DeleteTaskCategory moves all affected live tasks to the uncategorized bucket.
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

// SetTaskCategory updates one live task without interrupting its runtime.
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// SetTasksCategory applies one category change to several tasks at once. The
// database write and the in-memory refresh share taskStateMu, so a concurrent
// single-task update cannot interleave and leave a live DTO stale. The returned
// set holds the ids that were actually moved; callers report the rest as gone.
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

// DeleteCompanyWithAssets keeps the database cascade and live task handles in
// one manager-level critical section. This closes the gap where a task could
// commit its company scope immediately before registration and miss the
// post-delete in-memory sweep.
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if companyID != id {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}

// ReplaceTaskLLMProfiles resets a task's ordered provider chain and mirrors the
// committed state onto the live task handle. Terminal tasks are editable too —
// their 主 Agent 对话 keeps running on the chain after the task finishes.
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	m.mu.Unlock()
	// 终态任务不重开额度阻塞意图:任务已经没有 worker 在跑,重开只会把它们从
	// blocked 挪到 open——那里既没人执行,也不再满足「重跑意图」的可重跑条件,
	// 反而变成停滞状态。终态任务想接着跑,走重跑意图/新增目标,那条路会把任务重新
	// admit 回运行态。
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		m.rememberDescriptionSecrets(pt.ID, pt.Description)
		t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
		m.attachTaskRuntime(t)
		m.tasks[id] = t
		loaded = append(loaded, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetPaused(n, paused); err != nil {
		return err
	}
	var pausedTask *Task
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
		})
		if paused {
			pausedTask = t
		}
	}
	m.mu.Unlock()
	if pausedTask != nil {
		pausedTask.SuspendRuntime(m.listeners)
	}
	return nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt sql.NullTime
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    finish_reason=CASE WHEN $2 IN ('done','failed','timeout') THEN finish_reason ELSE '' END,
	    paused=false,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    first_run_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE deadline_at
	    END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at`, n, status, queued, mode, preservePosition, expectedStatus).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			if !pgdb.IsTerminal(status) {
				state.FinishReason = ""
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the user pause. queue_mode is intentionally retained so resuming a never-run
// bootstrap task still performs goal decomposition, but the next enqueue receives
// a new queued_at timestamp and therefore moves to the FIFO tail.
func (m *Manager) ApplyTaskPause(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, queued=false, queued_at=NULL
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,'')`, n).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	var pausedTask *Task
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = mode
		})
		pausedTask = t
	}
	m.mu.Unlock()
	if pausedTask != nil {
		pausedTask.SuspendRuntime(m.listeners)
	}
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode`, n, mode).Scan(&queuedAt, &committedMode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = 不限).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// ExtendTaskDeadline shifts a task's deadline forward after a host suspend gap.
func (m *Manager) ExtendTaskDeadline(id string, delta time.Duration) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, err
	}
	secs := int64(delta.Seconds())
	if secs <= 0 {
		return 0, nil
	}
	dl, err := m.pg.ExtendTaskDeadline(n, secs)
	if err != nil || dl == nil {
		return 0, err
	}
	dlUnix := dl.Unix()
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	return m.SetTaskStatusGuardedWithReason(id, status, defaultFinishReason(status))
}

// defaultFinishReason maps a terminal lifecycle status to its reason when the
// caller does not know more (the planner/metadata paths override it).
func defaultFinishReason(status string) string {
	switch status {
	case "done":
		return "completed"
	case "timeout":
		return "timeout"
	case "failed":
		return "failed"
	default:
		return ""
	}
}

// SetTaskStatusGuardedWithReason is SetTaskStatusGuarded plus an explicit reason.
func (m *Manager) SetTaskStatusGuardedWithReason(id, status, reason string) (won bool, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err = m.pg.SetTerminalStatusGuardedWithReason(n, status, reason)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	var finished *Task
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.FinishReason = reason
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
		finished = t
	}
	m.mu.Unlock()
	if finished != nil {
		finished.SuspendRuntime(m.listeners)
	}
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	return m.SetTaskStatusWithReason(id, status, defaultFinishReason(status))
}

// SetTaskStatusWithReason persists a lifecycle status and its finish reason.
func (m *Manager) SetTaskStatusWithReason(id, status, reason string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetStatusWithReason(n, status, reason); err != nil {
		return err
	}
	var finished *Task
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.FinishReason = reason
			// Mirror the DB's completed_at stamp on the live handle so the DTO shows
			// the finish time without a reload (terminal -> stamp once; else clear).
			if pgdb.IsTerminal(status) {
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
		if pgdb.IsTerminal(status) {
			finished = t
		}
	}
	m.mu.Unlock()
	if finished != nil {
		finished.SuspendRuntime(m.listeners)
	}
	return nil
}

// DeleteTask removes a task and optionally its related global data. Traffic has
// no task-id column, so related exchanges are resolved by exact hosts from the
// task's asset rows. Files are staged before the database operation; traffic is
// staged while PostgreSQL excludes asset/anchor writers. Both are restored on a
// database failure and purged only after its commit.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	// Reclaim task-scoped background process handles BEFORE renaming the task
	// workspace: a running child holds its working directory open, which makes
	// the rename fail with "Access is denied" on Windows.
	m.mu.RLock()
	liveTask := m.tasks[id]
	m.mu.RUnlock()
	if liveTask != nil {
		liveTask.ShutdownRuntime(m.listeners)
	}
	m.releaseTaskMutationLeases(n)

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic && m.traffic != nil {
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			trafficStage, err = m.traffic.StageDeleteHostsExact(p.TrafficHosts)
			if err != nil {
				return err
			}
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare,
	)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted

	// PostgreSQL is now authoritative: finalize the staged external deletion and
	// forget the live task even if a final purge reports an error. Such errors are
	// typed so the HTTP layer can still tear down the task runtime instead of
	// incorrectly reviving a task whose database row is already gone.
	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.forgetTask(id, n)
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	victim := m.tasks[id]
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
	m.forgetTaskSecrets(numericID)
	m.forgetTaskMutationLeases(numericID)
	if victim != nil {
		victim.ShutdownRuntime(m.listeners)
	}
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

// stageTaskFiles atomically renames the task workspace and owned transcripts to
// a same-filesystem staging directory. The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, taskDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-")
	if err != nil {
		return nil, err
	}
	for _, source := range targets {
		staged := filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", len(stage.moves), filepath.Base(source)))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: staged})
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	err := os.RemoveAll(s.stageDir)
	s.done = true
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// 置顶任务优先，组内按置顶时间倒序；普通任务按 id 倒序。m.tasks 是 map，
	// 每次轮询都必须重排，id 则为同刻创建任务提供稳定且唯一的兜底顺序。
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking.
func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone is Notify plus a hint: a worker just finished intentID and that is
// what triggered this wake-up. The planner reads the accumulated triggers next
// round so it can spell out which intent finished (+ its output). Events pile up
// (debounce) until the round drains them via drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding records that a worker reported a finding on intentID (summary),
// then wakes the planner — so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoal records that one OR MORE goals were added in a single set_goals call —
// by the human via the main agent — then wakes the planner, so the next round spells
// out "人新增了 N 个目标：…" instead of the planner having to spot new open goals in
// the overview. One call → one trigger event (set_goals 的一次批量算一条，不逐条刷屏).
// The event survives an early-returning terminal round (drain happens after the gate),
// so a set_goals that revives a done task still surfaces it once the task is running.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that one OR MORE hints were added in a single add_hint call —
// by the human via the main agent, or by cross-task orchestration — then wakes the
// planner, so the next round is told "人新增了 N 条战略提示：…" and looks at them
// directly instead of having to spot the new hint folded into the graph overview.
// One call → one trigger event (a batched add_hint counts as one, not one per hint).
func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalDeleted records that the human deleted a goal (via 总览的目标管理), then
// wakes the planner so the next round spells out which goal was removed. The event
// survives an early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited records that the human edited a goal (via 总览的目标管理), then wakes
// the planner so the next round spells out the old→new change. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID (reason = 删除原因), then
// wakes the planner so the next round spells out which intent was removed and why.
// summary is the intent's text captured before deletion — needed for hard delete,
// where the node is gone by the time the planner reads the trigger. Applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyWatchdogTerminated records that Watchdog stopped one worker and wakes
// the planner. The event carries the settled state, reason and write counts so
// the next planning round can decide without re-reading the whole trace.
func (t *Task) NotifyWatchdogTerminated(ev agent.TriggerEvent) {
	if ev.Kind != "watchdog_terminated" || ev.IntentID <= 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, ev)
	t.trigMu.Unlock()
	t.Notify()
}

// HasPendingTriggers reports whether any worker/human trigger event is waiting
// to be consumed by the next planning round.
func (t *Task) HasPendingTriggers() bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	return len(t.pendingTriggers) > 0
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}

// TaskPersistentlyPaused reports whether the STORED lifecycle says paused. The cost
// cap uses it to tell "my pause write failed" from "a peer already paused this task":
// in the second case the engine bit must be left alone, not rolled back.
func (m *Manager) TaskPersistentlyPaused(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false
	}
	var paused bool
	if err := m.pg.QueryRow(`SELECT paused FROM tasks WHERE id=$1 AND deleted_at IS NULL`, n).Scan(&paused); err != nil {
		return false
	}
	return paused
}
