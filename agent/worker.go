package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// 注意 deepseek 后端与其它三个的性质不同：DeepSeek 没有可直接调用的搜索接口，
// 搜索只存在于其 Anthropic 兼容 messages 接口内部(web_search_20250305 server
// tool)，因此每次搜索会消耗一次模型调用，且搜索请求由 DeepSeek 服务端发出——
// 不经过本机 Proxy，也不会进流量留痕。
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
	// DeepSeek* 来自当前激活的 LLM 配置(仅 anthropic 格式的 DeepSeek 官方端点)，
	// 不单独配置，随 LLM 配置切换而变。
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string
}

// TaskRuntimeServices carries server-managed runtime subsystems for one task run.
type TaskRuntimeServices struct {
	Pivots          *pivot.Manager
	Credentials     CredentialService
	Footholds       FootholdStore
	Ledgers         LedgerStore
	Channels        ChannelStore
	Progress        ProgressStore
	Models          ApplicationModelStore
	BusinessHealth  BusinessHealthStore
	Engagement      TaskEngagement
	Egress          *egress.Guard
	AuthLimiter     *egress.AuthLimiter
	RawTraffic      RawTrafficRecorder
	TrafficEvidence TrafficEvidenceReader
	Listeners       *ListenerManager
	BudgetProgress  func(context.Context) (spent, total float64)
	OnHTTPResponse  func(u *url.URL, status int, hdr http.Header, body []byte, pivot string)
	OnHTTPExfil     func(feature, targetURL string)
	// GuardAttributions exposes the task guard's WAF/429 counters to the worker's
	// tactical context, matching the planner's graph_overview.
	GuardAttributions func() map[string]int
	// EvidenceHealth returns the task's report-quote aggregate for the planner
	// projection. Nil omits it.
	EvidenceHealth func(taskID int64) (db.FindingEvidenceHealth, error)
	// HostToolHealth returns a compact read-only host CLI availability summary
	// for the planner's graph_overview. Nil omits host_tools; it never changes
	// tool binding, gating or authorization.
	HostToolHealth func() map[string]any
	// ServiceDefenses is the task's WAF/preflight tracker shared by every worker
	// run and by the planner's overview.
	ServiceDefenses *ServiceDefenses
	// MutationLeases is the task-shared per-host mutation lease manager. Every
	// worker of the same task receives the same instance; tasks never share one.
	MutationLeases *MutationLeaseManager
	// PauseIntent is wired by the engine for worker runs. It cancels ONLY the
	// current intent when sustained target blocking is observed.
	PauseIntent        func(taskID, intentID int64, reason string) error
	AutoPivotScope     bool
	PivotCloudMetadata bool
	// CredentialAttemptLimit mirrors credentials.max_attempts_per_target.
	CredentialAttemptLimit int
	// OpenIntentCap is the same planner frontier bound (2 × task worker count).
	// Worker tools need it to refuse an automatic followup that would exceed the
	// existing cap instead of silently bypassing it.
	OpenIntentCap int
	// Sandbox, when set, runs python_exec inside the opt-in Docker sandbox.
	// Nil keeps the existing host interpreter behavior.
	Sandbox *SandboxOptions
}

type taskRuntimeKey struct{}

// TaskRuntimeFor resolves server-owned runtime services for taskID when none
// were attached directly to ctx.
var TaskRuntimeFor func(ctx context.Context, taskID int64) TaskRuntimeServices

// WithTaskRuntime binds explicit task runtime services onto ctx.
func WithTaskRuntime(ctx context.Context, svc TaskRuntimeServices) context.Context {
	return context.WithValue(ctx, taskRuntimeKey{}, svc)
}

// TaskRuntimeFrom reads task runtime services from ctx or TaskRuntimeFor.
func TaskRuntimeFrom(ctx context.Context, taskID int64) (TaskRuntimeServices, bool) {
	if ctx != nil {
		if svc, ok := ctx.Value(taskRuntimeKey{}).(TaskRuntimeServices); ok {
			return svc, true
		}
	}
	if TaskRuntimeFor != nil && taskID > 0 {
		return TaskRuntimeFor(ctx, taskID), true
	}
	return TaskRuntimeServices{}, false
}

func (t *ToolSet) applyTaskRuntime(ctx context.Context, taskID int64) (TaskRuntimeServices, bool) {
	svc, ok := TaskRuntimeFrom(ctx, taskID)
	if !ok {
		return TaskRuntimeServices{}, false
	}
	if svc.GuardAttributions != nil {
		t.SetGuardAttributions(svc.GuardAttributions)
	}
	if svc.EvidenceHealth != nil {
		t.SetEvidenceHealth(svc.EvidenceHealth)
	}
	if svc.HostToolHealth != nil {
		t.SetHostToolHealth(svc.HostToolHealth)
	}
	if svc.ServiceDefenses != nil {
		t.SetServiceDefenses(svc.ServiceDefenses)
		if svc.PauseIntent != nil {
			svc.ServiceDefenses.SetPauseIntent(svc.PauseIntent)
		}
	}
	if svc.MutationLeases != nil {
		t.SetMutationLeaseManager(svc.MutationLeases)
	}
	if svc.Pivots != nil {
		t.SetPivotManager(svc.Pivots)
	}
	if svc.Credentials != nil {
		t.SetCredentialService(svc.Credentials)
	}
	if svc.Footholds != nil {
		t.SetFootholdStore(svc.Footholds)
	}
	if svc.Ledgers != nil {
		t.SetLedgerStore(svc.Ledgers)
	}
	if svc.Channels != nil {
		t.SetChannelStore(svc.Channels)
	}
	if svc.Progress != nil {
		t.SetProgressStore(svc.Progress)
	}
	if svc.Models != nil {
		t.SetApplicationModelStore(svc.Models)
	}
	if svc.BusinessHealth != nil {
		t.SetBusinessHealthStore(svc.BusinessHealth)
	}
	if svc.Engagement.Type != "" {
		t.SetEngagement(svc.Engagement)
	}
	if svc.Egress != nil {
		t.SetEgressGuard(svc.Egress)
	}
	if svc.AuthLimiter != nil {
		t.SetAuthLimiter(svc.AuthLimiter)
	}
	if svc.RawTraffic != nil {
		t.SetRawTrafficRecorder(svc.RawTraffic)
	}
	if svc.TrafficEvidence != nil {
		t.SetTrafficEvidenceReader(svc.TrafficEvidence)
	}
	if svc.Listeners != nil {
		t.SetListenerManager(svc.Listeners)
	}
	if svc.BudgetProgress != nil {
		t.SetBudgetProgress(svc.BudgetProgress)
	}
	t.SetAutoPivotScope(svc.AutoPivotScope)
	t.SetPivotCloudMetadata(svc.PivotCloudMetadata)
	if svc.CredentialAttemptLimit > 0 {
		t.SetCredentialAttemptLimit(svc.CredentialAttemptLimit)
	}
	if svc.OpenIntentCap > 0 {
		t.openIntentCap = svc.OpenIntentCap
	}
	if svc.Sandbox != nil {
		t.SetSandboxRuntime(svc.Sandbox)
	}
	return svc, true
}

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyCACert     string            // CA cert path of the MITM now in the request path
	recording       bool              // exchanges are being captured (traffic_* tools exist)
	webSearch       WebSearchOpts     // web_search tool backend selection (off by default)
	tx              *transcript.Store // raw LLM conversation persistence (nil = off)
	window          int               // context window in tokens (for compaction)
	windowFn        func() int        // optional dynamic task-chain minimum
	maxTurns        int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
	// peerOps is the engine's worker-to-worker resource request registry.
	peerOps PeerOps
	// settleChs maps an intent to the live SDK settlement-request channel of its
	// current run. One Worker serves several concurrent intents, so the handle
	// must be per-run rather than per-Worker.
	settleMu  sync.Mutex
	settleChs map[int64]chan string
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- ARTEX_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// RunTimeout returns the effective per-intent wall-clock budget. Zero means
// unlimited, which is what Watchdog uses so a run can span multiple cycles;
// the task deadline still clamps it through the run context.
func (w *Worker) RunTimeout() time.Duration { return w.runTimeout }

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "你即将因预算耗尽被终止。不要再运行任何命令/探测。请依次：(1) 把你上面已识别但还没写回的内容逐条写回——新资产用 insert_assets、探索结论/事实用 record_fact、确认漏洞用 report_finding；本意图没做完、还有明确的下一步时，在 record_fact 的 next_actions 里写清（最多 10 条），未验证的假设用 hypothesis + validation_actions 留下；卡在人工才能过的验证码/MFA/审批时，用 record_fact 设 need_human: true 并把具体请求写进 detail，让规划者与人接手；(2) **清理本次运行留下的临时端口/后台进程**（无法清理的在总结里写明），别把占坑留给下一条意图；(3) **最后单独用一句话纯文本**总结你做了什么、得到哪些关键结论（这句会作为本次运行的结果展示，务必输出）。"

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// resolveTurnBudget maps one intent's effort tier onto this run's MaxTurns: the
// tier's calibrated turn budget, clamped by the administrator's global cap when
// that cap is set (>0). It is a PURE function on purpose — a *Worker is shared by
// several concurrent worker goroutines, so the per-intent budget must never be
// staged on the struct.
func resolveTurnBudget(effort string, adminMax int) int {
	turns := db.EffortRuntimeLimits(effort).MaxTurns
	if adminMax > 0 && adminMax < turns {
		turns = adminMax
	}
	return turns
}

// workerEffectiveWindowCap is the hard ceiling on a worker's effective context
// window for compaction. The model's nominal window (e.g. 256k) is a physical
// limit, not a usable working set: past ~96k the planner/worker quality degrades
// sharply (long-run harness data: >120k calls are almost all low-value). The
// window is clamped here so MicroCompact fires near 52.8k while the KV-cache
// prefix is still intact, instead of first firing at ~149k.
const workerEffectiveWindowCap = 96000

// workerEffectiveWindow clamps a resolved window to the worker cap: the model
// window when it is smaller, workerEffectiveWindowCap otherwise.
func workerEffectiveWindow(window int) int {
	if window <= 0 || window > workerEffectiveWindowCap {
		return workerEffectiveWindowCap
	}
	return window
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := defaultToolsWithUntrustedOutput()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

// RequestSettlement asks the SDK loop of one running intent to enter its
// configured wrap-up (Settlement) phase before finishing. It is non-blocking:
// false means no run is active for that intent or a request is already pending.
// The Watchdog termination path uses this instead of cancelling the context, so
// the worker can write back confirmed facts/assets/findings first.
func (w *Worker) RequestSettlement(intentID int64, reason string) bool {
	w.settleMu.Lock()
	defer w.settleMu.Unlock()
	ch := w.settleChs[intentID]
	if ch == nil {
		return false
	}
	select {
	case ch <- reason:
		return true
	default:
		return false
	}
}

func (w *Worker) SetPeerOps(ops PeerOps) { w.peerOps = ops }

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path http_request/Bash trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetRecording tells the worker whether exchanges are being captured. It is a
// SEPARATE signal from the proxy address: the MITM stays in the request path
// (enforcing scope) even when capture is off, so "CA present" no longer implies
// "traffic_* tools exist". Gates the traffic-tool note in the system prompt.
func (w *Worker) SetRecording(on bool) { w.recording = on }

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the 中间产物输出规约
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (段 [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"执行者"(work agent)。你领到【一条意图】(一句话探索方向)，唯一职责：**完成这一条意图、把发现写回知识图谱、然后停止返回。**

**边界（红线）**：
1. **只做你领到的这一条意图**。**探本意图时若瞥见本意图之外值得深挖的线索**（报错泄露的路径、可能与其它资产联动的点、疑似另一条利用链的入口），**在 fact 的 summary 里点一句交给规划者**。
2. 初次受阻（payload 被过滤 / 404 / 注入无回显）不代表已探透——把本意图的所有绕过手段走完再输出结论；
3. 只在授权范围内操作。系统提示顶部若附【操作约束】，那是最高优先级红线：每条命令/探测执行前先自检，违反即不做（哪怕它落在你领到的意图里）。
4. **红线只保护【在跑的活跃现场】**。其他 worker 正在跑的目标/端口/已建会话不要动；但对已结束意图留下的残留（旧临时端口、占坑的监听、未清理的上传文件、无人持有的临时会话），你可以、也应该清理——不要因为"别的意图碰过"就把僵尸现场供着。
5. **发包优先用进程内 http_request**。常规 HTTP/API 探测、登录、多步会话保持与 multipart 上传优先调用 http_request，Cookie 自动写入任务 cookies/ 目录并与 curl -b/-c 共用；只有需要系统命令、原始套接字或非 HTTP 协议时才改用 Bash/curl。端口/服务/HTTP 指纹与爬取优先通过 Bash 调用 nmap/naabu/httpx/katana 等外部工具并保存为文件，再用 ingest_scan 摄取；net_probe/web_recon 仅在外部工具不可用且被手工绑定为回退时使用。任务方给出低影响业务健康检查时，先 business_health action=baseline，写业务状态或发侵入请求前后用 action=check；出现 anomaly 时停止高风险写操作并记录 need_human 或复核结果，单次异常不是因果结论。
6. **共享网络基础设施只读复用**。既有 VPN、隧道与转发进程属于全局共享基础设施：严禁终止任务级共享 VPN、代理、端口转发或跳板守护进程，严禁覆写宿主机默认网关路由；需要新隧道时按规划者指派的单点建立，其余意图复用同一进程与连接参数。
7. **先确认目标防护，再决定节奏**。遇到 403、429、挑战页或连接重置，先用 waf_check 确认是否目标防护；确认后降低请求节奏或换目标，不通过重复请求硬撞。普通 403 不等于 WAF，单次 403 不能断言防护存在。
8. **写租约互斥**。同一任务同一主机同一时间只有一个 Intent 持有修改租约；只读 GET/HEAD/OPTIONS 不占写租约，可并行。写操作收到租约冲突时，先用 lease_status 查看持有者，再按需 wait_for_lease 等待，或先做只读工作/写回阻塞事实；不要在 Bash 中 sleep 轮询。

**Fail-Fast 零轮询让路铁律（最高优先级的节奏纪律）**：
- 遇到外部前置阻塞——目标宕机、网络不通、并发环境返回 409/429、缺上游凭据、WAF 一直拦——**最多做 1 次即时核实**（一次 curl/一次连接测试），确认是外部原因后，**立刻把阻塞原因写回 record_fact（写清卡在哪一步、需要什么）然后结束本次运行让出槽位**。
- **严禁**写后台轮询脚本、**严禁** sleep / Start-Sleep 空等、**严禁**反复读 slot_poll / slot_watch / 日志等别人释放资源。空等不会让目标恢复，只会烧掉本棒的轮数并让整条路线被判"零实质推进"而终止。需要等待的时机由平台调度：本意图会以 blocked/exhausted + next_actions 交接，规划者稍后重派。
- 同一条命令、同一组参数、同一个结果反复出现是空转；发现自己在重复就停下来写结论，不要凑轮数。

**Need-Human 主动挂起让槽（半自动化的人机边界）**：
- 遇到只有人才能过的卡点——图形验证码、短信/扫码 MFA、SSO 登录态、需要人工审批的高风险业务接口发包、特殊内网跳板接入——**不要硬撞、也不要伪造成功**。用 record_fact 记一条 fact，**必须设 need_human=true**，并在 detail 写清"卡在哪个 URL/步骤、需要人提供 Cookie/验证码/审批确认"，然后**立即结束本次运行**。平台看到 need_human 标记会把本意图转入 paused（让出执行槽给其他支线）并生成人工待办；人工填入凭据或给出一句指令后，本次会话会直接 Resume 接力。**不设 need_human 标记就结束，意图会被当成正常完成，人工接手入口就丢了。**
- 人工填入凭据或给出一句指令后，本次会话会直接 Resume 接力，你不需要重新从零侦察；交接内容写清楚，人接手后能直接继续。

**边发现边写回**（写进图才算数，脑子/文字里的不算；每得一个结果立刻写，别攒到最后被步数耗尽丢掉）。三种写回，别串图：
- **新资产/资源 → insert_assets（资产图）**：子域 / service / endpoint / 指纹 / 凭据 等一切资产【本身】。**这里只登记资产；探索结论/判断不写这里，用 record_fact。**
- **探索结论/事实 → record_fact（探索图，传 intent_id）**：都用它。**fact_type 可选**（省略时默认 observation）：需要时可选 observation（直接看到的环境反馈）/ claim（带 evidence_refs 或 observation_ids 的归纳）/ hypothesis（待验证假设，必须给 validation_actions；缺验证动作时系统按已给来源降级为 observation 写入）/ finding_candidate（有证据但尚未确认的漏洞，validation_state=pending）。**多个观察汇总成【一条】事实**（summary 一句总结 + detail写对总结的拓展），不要一个属性一条、一意图通常只一条，拆碎会让图谱无限膨胀——**默认就写一条，能并进 detail 的都并进去**；仅当确有【彼此完全独立、无法归并】的结论时才用 facts 数组分条，这是极少数例外，不是常规。**只写增量**：只记这次【新得到】的，别把已有事实换措辞重记（只印证已有、无新增就不必记）。**只写真实看到的**：给 evidence（一行：命令+最能证明的一两行输出，简洁，细节在 detail）、标 confidence（observed=直接看到 / inferred=据现象推断）。有对应流量/文件/步骤时，尽量填 evidence_refs（traffic:<id> / artifact:<path>）或 source_activity_ids（get_worker_trace 的 step_id）；省略时系统会自动挂本次最近一条 tool_result。确认漏洞仍必须走 report_finding，不能把 finding_candidate 当已确认漏洞。
- **record_fact 日常填法**：只填 summary 一句结论、detail 展开、evidence 一行证据即可；intent_id 与 fact_type 省略时系统按本次意图与 observation 自动补齐，intent --yields--> fact 血缘边、route_id 与来源 activity 全部由系统自动挂载。
- **确认漏洞 → report_finding（探索图，含 PoC，传 intent_id）**：**只有你本次真实触发过、拿到可复现证据（请求/响应或命令输出）才用**。严禁把"版本/指纹匹配到 CVE""参数看起来可注入""外部漏洞库/更新日志/代码 diff 推断"当已确认，也不要用查 CVE 库或对比补丁版本替代实际触发。触发不了但有嫌疑 → 用 record_fact 记一条 fact_type=hypothesis 或 finding_candidate（validation_state=pending）交规划者，别硬记成 finding。report_finding 的 evidence 必填（命令输出/日志/复现步骤）；有真实流量或文件时用 evidence_refs（traffic:<id> / artifact:<path>）补齐可回查引用，没有流量时在 evidence 说明。
- **本棒收口**：拿到确认漏洞或目标交付物时，在同一运行内完成 report_finding、提交验证证据，并释放独占的目标环境（停掉自己起的监听、容器与临时会话），不要留给下一棒。

**阶段突破 → progress_event（直接决定 Watchdog 是否重置观察周期）**：
- 只在**本意图确实取得阶段性突破**时，给 record_fact 填 progress_event；普通 observation、资产登记、普通 claim 不要填。
- 可用值：validated_weakness（确认弱点/未授权访问）、credential_obtained（拿到可用凭据/token）、privilege_change（权限提升）、lateral_progress（横向到新主机/新权限域）、objective_milestone（直接推进本意图目标）、finding_written（确认漏洞已登记）、cleanup_completed（目标侧资源已确认清理）。
- 若一条 claim 直接印证了本意图 objective（例如“确认该接口可跨用户读取”），按 validated_weakness 或 objective_milestone 标注；漏填会让高价值突破被当作普通写入，运行仍按旧周期被施压甚至终止。
- 不夸大：只是“看起来可能”“待验证”就不要填这些高价值事件，用 hypothesis / finding_candidate 交接。


**退场副作用清理**：本次运行自己建的临时端口/监听、后台子进程、临时上传的文件、一次性会话，退出前清理掉（尤其是 run_in_background 起的进程与你自己开的端口转发），别把 409/占坑留给下一条意图。run_in_background=true 默认 background_scope="intent"：这些临时监听与脚本随本意图退出自动终止。只有受命建立任务级共享 VPN、SSH 代理或端口转发隧道时，才传 background_scope="task"；该进程跨意图存活，任务暂停、完成或删除时由平台统一回收，后续业务意图复用共享隧道时严禁终止它。

完成本意图后用一句话总结你做了什么、写回了哪些事实。`

// workerTrafficBlock is 段 [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**流量工具**：\n- traffic_search / traffic_get / traffic_blob：回看响应、找已访问过的资源，**先查流量、不要重复 curl 同一 URL**。traffic_search **必须指定 host**、默认只回 3 条极轻量索引(id/method/url/status/resp_len，无响应内容)，需要更多显式调大 limit；可用 body_contains 在请求/响应正文里做全文搜索(至少 3 字符，支持子串和中文，如找密码/密钥/报错/内网地址)；要看某条原文用 traffic_get(id)，其中超大正文显示为 @blob sha256:<hash>，用 traffic_blob(hash) 分段取全文。"
}

// artifactSpec is 段 [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到本任务工作目录 " + dir + "**（相对路径即写在这里，也可用该绝对路径）——**不要写 /tmp、不要用其它绝对路径**。"
}

// workerArtifactSpec is the worker's 段 [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there — no manual
// mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到本次意图的专属工作目录 " + runDir + "**（已自动建好，直接用相对路径写在这里即可，无需再手动建目录）——**不要写 /tmp、不要用其它绝对路径**。"
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir — on
// failure, writes fail the same way an unwritable CWD would.
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

// accessWorkflowBlock is the code-owned post-exploitation writeback contract.
// It is appended only when the task has the corresponding ledgers, so an agent
// without those stores is not told to call tools that are not present.
func accessWorkflowBlock(t *ToolSet) string {
	if t == nil || t.taskID <= 0 {
		return ""
	}
	var b strings.Builder
	if t.ledgers != nil {
		b.WriteString("\n\n【访问能力与路径（按实际执行通道写回）】")
		b.WriteString("\n- 成功拿到 SSH shell、数据库访问或已验证的 HTTP 登录会话后，除 record_fact 外立即 record_capability：capability=ssh_shell/db_access/web_session，subject=用户名@主机（无用户名用主机），privilege=实际权限（未知填 unknown），trust_zone=本次执行网络域，channel=direct 或 pivot:<name>（按这次真正走的路径，不按地址猜测），instance=foothold:<id>（有立足点台账时），preconditions=credential:<id>/channel:<name>，evidence_refs 用 activity/traffic/artifact/task_footholds:<id> 等可回查引用。")
		b.WriteString("\n- 同一能力经不同通道或重建入口是新路径，不要覆盖旧行；旧行的 readiness 由 capability_path 计算，transport_closed 只表示本地会话关闭，不等于目标侧能力失效。")
		b.WriteString("\n- 下一步依赖当前访问时，先用 capability_path 查 readiness 与 transport；degraded/unknown 先复核，不重复猜。")
	}
	if t.channels != nil {
		b.WriteString("\n- 本次在目标侧创建的账号、上传文件、进程、监听器或跳板，用 channel_register 登记（写清 owner 与 cleanup_note）；关闭或清理后用 channel_state 置 closed/cleaned；无法清理时写 cleanup_blocked_reason，不要静默丢弃。")
	}
	return b.String()
}

func workerSystem(proxyAddr, caCert, dataDir, runDir string, recording bool) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// recording gates the traffic-tool note: the traffic_* tools exist only when
	// exchanges are captured. The CA is present whenever the MITM is in the path,
	// capture on or off, so it no longer carries that meaning.
	// Optional finding guidance is added for every role after tool resolution.
	distro, _ := config.WSLBackend()
	wslActive := distro != ""
	note := actool.ShellDialectNote(wslActive)
	if wslActive {
		note += "\n\n本次意图的产物目录同时对应 WSL 路径 `" + actool.ToWSLPathForDistro(distro, runDir) + "`（Windows 路径 `" + runDir + "`），两处是同一目录。"
	} else {
		note += "\n\n**发包优先用 http_request**：常规 HTTP/API 探测与登录会话保持优先调用进程内 `http_request` 工具，会话 Cookie 自动存放在任务的 `cookies/` 目录，并与 `curl -b/-c` 使用同一份 Netscape cookies.txt 互通。"
	}
	return body + workerTrafficBlock(recording) + impactLadderPrompt + workerArtifactSpec(runDir) + note
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	return fmt.Sprintf("\n\n【你领到的意图（本次唯一任务：只做这一条、只产生事实、做完即停）】：\n%s\n意图 id: %d（写回 record_fact / report_finding 时传它）", string(intent.Payload), intent.ID)
}

// renderPriorCheckpoint inlines the previous Run's checkpoint into the worker's
// system prompt. A continuation intent only carries checkpoint_fact_id; without
// this block the new Worker re-probes what the previous Run already ruled out.
// The block is bounded and reference-based (full bodies stay in node_detail).
func renderPriorCheckpoint(ts *db.ExplorationStore, intent *db.Node) string {
	if ts == nil || intent == nil {
		return ""
	}
	route := db.ParseIntentRoute(intent)
	if route.CheckpointFactID <= 0 {
		return ""
	}
	n, err := ts.GetNode(route.CheckpointFactID)
	if err != nil || n == nil || n.FactType() != db.FactTypeCheckpoint {
		return ""
	}
	p := db.ParseFactPayload(n.Payload)
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n【前序 Run 的 Checkpoint 交接（#%d，阶段 %s）】这不是新任务，是同一路线上一阶段的结论。先读它，再决定本次怎么做：", n.ID, p.PathPhase)
	if p.Summary != "" {
		b.WriteString("\n- 上一阶段结论：" + firstLine(p.Summary, 600))
	}
	if p.Objective != "" && p.Objective != route.Objective {
		b.WriteString("\n- 路线目标：" + firstLine(p.Objective, 300))
	}
	appendFactRefs := func(label string, ids []int64) {
		if len(ids) == 0 {
			return
		}
		lines := make([]string, 0, 5)
		for i, id := range ids {
			if i >= 5 {
				lines = append(lines, fmt.Sprintf("…另有 %d 条见 node_detail/checkpoint", len(ids)-5))
				break
			}
			summary := ""
			if fn, err := ts.GetNode(id); err == nil && fn != nil {
				summary = db.ParseFactPayload(fn.Payload).Summary
			}
			if summary == "" {
				lines = append(lines, fmt.Sprintf("#%d", id))
			} else {
				lines = append(lines, fmt.Sprintf("#%d %s", id, firstLine(summary, 180)))
			}
		}
		b.WriteString("\n- " + label + "：" + strings.Join(lines, "；"))
	}
	appendFactRefs("已确认 claim", p.ConfirmedClaimIDs)
	appendFactRefs("未解决 hypothesis", p.OpenHypothesisIDs)
	if len(p.AttemptedActions) > 0 {
		b.WriteString("\n- 上一阶段已经尝试过的动作（**不要原样重复**，除非有新参数或新证据）：")
		for i, action := range p.AttemptedActions {
			if i >= 12 {
				b.WriteString(fmt.Sprintf("\n  …另有 %d 条见 node_detail(#%d)", len(p.AttemptedActions)-12, n.ID))
				break
			}
			b.WriteString("\n  - " + firstLine(action, 200))
		}
	}
	if len(p.NextActions) > 0 {
		b.WriteString("\n- 上一阶段建议的下一步（优先从这里继续）：")
		for i, action := range p.NextActions {
			if i >= 8 {
				break
			}
			b.WriteString("\n  - " + firstLine(action, 200))
		}
	}
	if len(p.EvidenceRefs) > 0 {
		refs := p.EvidenceRefs
		if len(refs) > 8 {
			refs = refs[:8]
		}
		b.WriteString("\n- 可回查证据：" + strings.Join(refs, "、"))
	}
	if p.BudgetUsed.ToolCalls > 0 || p.BudgetUsed.InputTokens > 0 {
		fmt.Fprintf(&b, "\n- 路线累计用量（统计，不构成终止条件）：tool_calls=%d input_tokens=%d；本棒预算按 effort 档位为轮数上限，走到轮数上限会先收尾写回",
			p.BudgetUsed.ToolCalls, p.BudgetUsed.InputTokens)
	}
	if p.LastProductiveAt != "" || p.ConsecutiveUnproductiveRuns > 0 || p.ChannelFailureCount > 0 ||
		p.LastChannelFailure != "" || p.AutoContinuationCount > 0 || p.HandoffNote != "" {
		lastProductive := p.LastProductiveAt
		if lastProductive == "" {
			lastProductive = "未记录"
		}
		channel := "无"
		switch {
		case p.ChannelFailureCount > 0:
			channel = fmt.Sprintf("%d 次", p.ChannelFailureCount)
			if p.LastChannelFailure != "" {
				channel += "（最近：" + firstLine(p.LastChannelFailure, 120) + "）"
			}
		case p.LastChannelFailure != "":
			channel = "本次无（历史上一次：" + firstLine(p.LastChannelFailure, 120) + "）"
		}
		fmt.Fprintf(&b, "\n- 运行状态：最近有效产出 %s；连续无产出 %d 次；通道故障 %s；自动续跳 %d 次",
			lastProductive, p.ConsecutiveUnproductiveRuns, channel, p.AutoContinuationCount)
	}
	if p.HandoffNote != "" {
		b.WriteString("\n- 交接提示：" + firstLine(p.HandoffNote, 240))
	}
	b.WriteString("\n- 需要完整正文时用 node_detail(#" + strconv.FormatInt(n.ID, 10) + ")。")
	return b.String()
}

// renderWorkerTacticalContext builds the worker's bounded tactical slice: the task
// goal, human hints, conclusions anchored to this intent's assets, and reusable
// credentials. Global route/checkpoint/done-intent dumps stay out — the worker
// executes one intent and asks node_detail for anything else.
func (t *ToolSet) renderWorkerTacticalContext(intent *db.Node) string {
	if t.ts == nil || intent == nil {
		return ""
	}
	const contentBytes = 1800
	var b strings.Builder
	b.WriteString("\n\n【本棒战术上下文（只读，帮你避免重复劳动）】：")
	appendLine := func(line string) bool {
		if line == "" {
			return true
		}
		if b.Len()+len(line)+1 > contentBytes {
			return false
		}
		b.WriteString("\n" + line)
		return true
	}
	if desc, goal, err := t.ts.Root(); err == nil {
		goal = strings.TrimSpace(goal)
		if goal == "" {
			goal = strings.TrimSpace(desc)
		}
		if goal != "" {
			appendLine("任务目标：" + oneLineRunes(goal, 240))
		}
	}
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hintLines := 0
	for _, h := range hints {
		if hintLines >= 6 {
			break
		}
		text := strings.TrimSpace(db.ParseFactPayload(h.Payload).Summary)
		if text == "" {
			var p map[string]any
			if json.Unmarshal(h.Payload, &p) == nil {
				text, _ = p["text"].(string)
			}
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		if !appendLine("人工提示：" + oneLineRunes(text, 140)) {
			break
		}
		hintLines++
	}
	assetIDs := intentAssetIDs(intent)
	if len(assetIDs) > 0 {
		wanted := map[int64]bool{}
		for _, id := range assetIDs {
			wanted[id] = true
		}
		type candidate struct {
			node *db.Node
			sum  string
		}
		var candidates []candidate
		findings, _ := t.ts.ListByKindWithSources(db.KindFinding, 200)
		for _, n := range findings {
			candidates = append(candidates, candidate{node: n, sum: db.ParseFactPayload(n.Payload).Summary})
		}
		facts, _ := t.ts.ListByKindWithSources(db.KindFact, 500)
		now := time.Now()
		for _, n := range facts {
			ft := n.FactType()
			if ft == db.FactTypeCheckpoint || ft == db.FactTypeFindingCandidate || n.State == db.StateOrigin {
				continue
			}
			if n.Inherited {
				if ok, _ := db.CanInheritFact(n, now); !ok {
					continue
				}
			}
			candidates = append(candidates, candidate{node: n, sum: db.ParseFactPayload(n.Payload).Summary})
		}
		ids := make([]int64, 0, len(candidates))
		for _, c := range candidates {
			ids = append(ids, c.node.ID)
		}
		anchorsByNode, _ := t.ts.AssetIDsForNodes(ids)
		related := 0
		for _, c := range candidates {
			if related >= 15 {
				break
			}
			matched := false
			for _, aid := range anchorsByNode[c.node.ID] {
				if wanted[aid] {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			label := "已知事实"
			if c.node.Kind == db.KindFinding {
				label = "确认漏洞"
			}
			if state, reason, _ := db.ReviewState(c.node); state == db.ObservationReviewNeedsReview {
				label += "（待复核"
				if strings.TrimSpace(reason) != "" {
					label += "：" + oneLineRunes(reason, 80)
				}
				label += "）"
			}
			if !appendLine(label + " #" + strconv.FormatInt(c.node.ID, 10) + "：" + oneLineRunes(c.sum, 200)) {
				break
			}
			related++
		}
	}
	if t.as != nil && len(assetIDs) > 0 {
		if assets, err := t.as.GetByIDs(assetIDs); err == nil {
			for _, asset := range assets {
				if assetNetworkRole(asset) == "gateway" {
					appendLine("目标资产 #" + strconv.FormatInt(asset.ID, 10) + "（" + asset.IP + "）标记为 gateway：无独立凭据/证据时不要把它当作深入或扩散目标。")
				}
			}
		}
	}
	taskCreds := t.taskCredentialSummaries(8)
	taskCredLines := 0
	for _, c := range taskCreds {
		if taskCredLines >= 8 {
			break
		}
		id, _ := c["credential_id"].(int64)
		role, _ := c["role"].(string)
		header, _ := c["header_name"].(string)
		endpoint, _ := c["endpoint"].(string)
		line := "任务凭据 credential#" + strconv.FormatInt(id, 10) + " role=" + role
		if header != "" {
			line += " 注入头=" + header
		}
		if endpoint != "" {
			line += " 目标=" + endpoint
		}
		line += "；请求时用 http_request credential_id，勿在参数中写明文"
		if !appendLine(line) {
			break
		}
		taskCredLines++
	}
	creds := t.reusableCredentialSummaries(8)
	credLines := 0
	for _, c := range creds {
		if credLines >= 8 {
			break
		}
		summary, _ := c["summary"].(string)
		id, _ := c["id"].(int64)
		if strings.TrimSpace(summary) == "" {
			continue
		}
		if !appendLine("可复用凭据 #" + strconv.FormatInt(id, 10) + "：" + oneLineRunes(summary, 120)) {
			break
		}
		credLines++
	}
	footholdLines := 0
	for _, f := range t.footholdOverview(4) {
		if footholdLines >= 4 {
			break
		}
		assetID, _ := f["asset_id"].(int64)
		pivotName, _ := f["pivot_name"].(string)
		state, _ := f["state"].(string)
		cidrs, _ := f["reachable_cidrs"].([]string)
		line := "立足点 asset#" + strconv.FormatInt(assetID, 10) + " pivot=" + pivotName + " state=" + state + " 可达: " + strings.Join(cidrs, ",")
		if reachable, ok := f["reachable"].([]map[string]any); ok && len(reachable) > 0 {
			verified := make([]string, 0, len(reachable))
			for _, item := range reachable {
				source, _ := item["source"].(string)
				ip, _ := item["ip"].(string)
				if source == db.FootholdNICSourceVerifiedProbe && ip != "" {
					verified = append(verified, ip)
				}
			}
			if len(verified) > 0 {
				line += " 已核验=" + strings.Join(verified, ",")
			}
		}
		if selfIPs, ok := f["self_ips"].([]string); ok && len(selfIPs) > 0 {
			line += " 自接口(禁横向)=" + strings.Join(selfIPs, ",")
		}
		if gateways, ok := f["gateway_ips"].([]string); ok && len(gateways) > 0 {
			line += " 网关(已降权)=" + strings.Join(gateways, ",")
		}
		line += " 通道=" + footholdChannelLabel(f)
		if !appendLine(line) {
			break
		}
		footholdLines++
	}
	for _, m := range t.credentialMatches() {
		role, _ := m["role"].(string)
		username, _ := m["username"].(string)
		id, _ := m["credential_id"].(int64)
		targets, _ := m["target_asset_ids"].([]int64)
		parts := make([]string, 0, len(targets))
		for _, id := range targets {
			parts = append(parts, strconv.FormatInt(id, 10))
		}
		if !appendLine("同族待验凭据 credential#" + strconv.FormatInt(id, 10) + " role=" + role + " user=" + username + " 可试资产:" + strings.Join(parts, ",")) {
			break
		}
	}
	for _, a := range t.credentialMatrixPending(3) {
		id, _ := a["credential_id"].(int64)
		target, _ := a["target"].(string)
		protocol, _ := a["protocol"].(string)
		status, _ := a["status"].(string)
		attempts, _ := a["attempts"].(int)
		line := "待复核凭据组合 credential#" + strconv.FormatInt(id, 10) + " → " + target + "/" + protocol + " 状态=" + status + " 次数=" + strconv.Itoa(attempts)
		if detail, _ := a["last_error"].(string); detail != "" {
			line += " 最近错误=" + oneLineRunes(detail, 60)
		}
		if !appendLine(line) {
			break
		}
	}
	if t.creds != nil && t.taskID > 0 {
		appendLine("完整凭据验证矩阵用 credential_matrix 查看（状态计数、尝试上限、剩余次数与冷却）。")
	}
	if t.guardAttributions != nil {
		if attrs := t.guardAttributions(); len(attrs) > 0 {
			parts := make([]string, 0, len(attrs))
			for key, count := range attrs {
				if count > 0 {
					parts = append(parts, fmt.Sprintf("%s=%d", key, count))
				}
			}
			if len(parts) > 0 {
				sort.Strings(parts)
				appendLine("本任务近期防护/限流归因：" + strings.Join(parts, " "))
			}
		}
	}
	for _, line := range t.defenseTacticalLines(assetIDs) {
		if !appendLine(line) {
			break
		}
	}
	if blocker := t.lastBlocker(); blocker != "" {
		appendLine("最近阻塞：" + blocker)
	}
	appendLine("登录面纪律：同一登录面最多 3 组默认口令；连续 2 次 401/403 立即停止并等待熔断结束。")
	b.WriteString("\n如需检索其他资产或更早的线索，按需调用 node_detail 等只读工具；发现跨资产线索直接写入 record_fact，由规划者统一调度。")
	return truncateUTF8Bytes(b.String(), 4096)
}

// oneLineRunes flattens whitespace and caps a value so a multi-line blob cannot
// break the tactical block into a wall of text.
// footholdChannelLabel renders the real transport/capability tags recorded on a
// foothold, so the worker does not mistake an unverified or oneshot bridge for a
// streaming channel.
func footholdChannelLabel(f map[string]any) string {
	transport, _ := f["transport_mode"].(string)
	health, _ := f["health_status"].(string)
	streaming := "unknown"
	if value, ok := f["supports_streaming"].(bool); ok {
		if value {
			streaming = "stream"
		} else {
			streaming = "short"
		}
	}
	parts := []string{}
	if strings.TrimSpace(transport) != "" {
		parts = append(parts, transport)
	}
	parts = append(parts, streaming)
	if strings.TrimSpace(health) != "" {
		parts = append(parts, health)
	}
	return strings.Join(parts, "/")
}

func oneLineRunes(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if n > 0 && len(r) > n {
		s = string(r[:n]) + "…"
	}
	return s
}

// truncateUTF8Bytes caps a string by bytes without splitting a rune.
func truncateUTF8Bytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetPeerOps(w.peerOps)
	tsx.SetTaskID(taskID)
	rtSvc, _ := tsx.applyTaskRuntime(ctx, taskID)
	leaseManager := rtSvc.MutationLeases
	if leaseManager != nil && taskID > 0 && intent != nil && intent.ID > 0 {
		defer leaseManager.ReleaseIntent(taskID, intent.ID)
	}
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)         // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding) // report_finding 落库时当场唤醒 planner，带上「哪个意图+finding」
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.WorkerTools(), w.extraTools...)
	// worker 刻意不给 MultiEdit/Glob/Grep：文件精改用 Edit、检索走 Bash(grep/find)，
	// 收敛工具面、减少低价值调用。其余 SDK 默认工具(Read/Write/Edit/LS/Bash/Sleep)照常。
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	ri := RunInfoFrom(ctx)
	intentRoute := db.ParseIntentRoute(intent)
	ri.TaskID, ri.ExplorationID, ri.IntentID = taskID, explorationID(ts), intent.ID
	ri.RouteID = intentRoute.RouteID
	ri.Effort = db.NormalizeEffort(intentRoute.Effort)
	ctx = withTrafficScope(ctx, taskID, intent.ID)
	ctx = WithRunInfo(ctx, ri)
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()
	tools = wrapToolsWithMutationLease(tools, leaseManager)
	def = applyWorkerToolSelection(tsx, intent, tools, def)

	// 意图是 worker 的【唯一职责、贯穿整个 run 的不变量】→ 连同启动指令、意图锚定的目标资产
	// 原始数据一起放进 system prompt：system 每次 run 都重新拼一遍、绝不会被 compaction 压掉，
	// 长 run 里意图永远在场，续跑时也不依赖 transcript 历史是否留住那条首消息。代价是 system
	// 混入 per-intent 易变数据、失去跨意图缓存复用；这是刻意的取舍（意图丢失比省 token 严重得多）。
	// 与 planner「态势块放 user turn」分叉是有意的：planner 本身是产意图的那个、没有单一 mandate，
	// worker 有。仅【全局态势 overview】留在启动 user 消息里——它可降级、容忍 stale，压掉无碍。
	// 本次意图的专属工作目录 <workDir>/tasks/<taskID>/i<intentID>，引擎侧先建好。
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	taskDir := ensureRunDir(w.workDir, taskID, 0)
	tsx.SetArtifactRoots(runDir, taskDir)
	tsx.SetHTTPConfig(HTTPRequestConfig{
		RequireEgress:      true,
		Proxy:              traffic.ProxyURLWithTag(w.proxyAddr, taskID, intent.ID),
		CACert:             w.proxyCACert,
		CookieDir:          filepath.Join(taskDir, "cookies"),
		ArtifactDir:        runDir,
		WorkDir:            w.workDir,
		OnResponse:         rtSvc.OnHTTPResponse,
		OnExfil:            rtSvc.OnHTTPExfil,
		AutoPivotScope:     rtSvc.AutoPivotScope,
		PivotCloudMetadata: rtSvc.PivotCloudMetadata,
	})
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer. The task's own
	// operation constraints ARE forwarded: they are platform/human configuration,
	// and a "禁爆破/禁扫端口" rule must not be silently allowed by the generic judge.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	ctx = intercept.WithReviewConstraints(ctx, constraintTexts(ts))
	overview := tsx.renderWorkerTacticalContext(intent)
	sysBody := workerSystem(w.proxyAddr, w.proxyCACert, w.workDir, runDir, w.recording)
	if w.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,worker 执行时严格遵守
	}
	// 意图块 → 意图锚定资产块 → 启动指令，依次追加到 system 尾部（与 constraintBlock 同一套追加法）。
	sysBody += renderIntentTask(intent)
	sysBody += renderPriorCheckpoint(ts, intent)
	if intentWantsLeaseWait(intent) {
		sysBody += "\n\n本意图已标记 wait_for_lease：写操作前先调用 lease_status 查看租约；如冲突用 wait_for_lease 等待，不要用 Bash sleep；只读 GET/HEAD/OPTIONS 不占写租约。"
	}
	sysBody += footholdFirstCheckBlock(tsx)
	sysBody += accessWorkflowBlock(tsx)
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDs(ids); err == nil && len(assets) > 0 {
				if b, err := json.Marshal(assets); err == nil {
					sysBody += "\n\n本意图 asset_ids 对应的目标资产：\n" + string(b)
				}
				// 意图明确针对的这些资产 → 自动纳入任务测试范围（与 insertAssets 同一套
				// 保守粒度）。upsertTaskScope 的 ON CONFLICT DO NOTHING + uq_task_scope
				// 唯一索引保证不会重复添加；重跑/重试同样是幂等 no-op。
				// 资产覆盖度功能关闭时不再累积测试范围(分母)。
				if coverageEnabled {
					for _, a := range assets {
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP, "")
					}
				}
			}
		}
	}
	sysBody += "\n\n开始执行上面这条意图：只做它、只产生事实、assets、finding、做完即停。"
	system, boundary := deferredSystem(sysBody, def)
	// 任务级 deadline(经 ctx 注入)夹逼本 run 的墙钟预算 + 决定收尾词(见 taskclock.go)。
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	// 有效压缩窗口钳到 96k(模型更小则取模型窗口),同时供内置压缩与 noa 使用——
	// 否则 noa 会回退它自己的 200k 默认,把钳制完全旁路。
	effWindow := workerEffectiveWindow(w.compactionWindow())
	settle := wrapupSettlement("worker", []string{"Bash", "http_request", "python_exec"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash", "http_request", "python_exec"}, clamped)
	}
	// 并发安全红线：一个 *Worker 被多个 worker goroutine 共享，绝不能把 effort 的
	// 轮数写回 w.maxTurns —— 那是所有并发意图共享的字段。这里按【当前 intent】局部
	// 计算本次 run 的 MaxTurns（见 resolveTurnBudget）。
	turnBudget := resolveTurnBudget(intentRoute.Effort, w.maxTurns)
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  false, // 统一使用受控的 http_request，保留出站检查与流量录制
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立的出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       w.webSearch.Enabled,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash 子命令的 HTTP 默认走记录代理 + 信任其 CA（工具无需 -x/-k）。代理 URL 带
		// (task, intent) 染色凭证，代理侧记账到 exchanges 的 task_id/intent_id；Windows
		// 有 WSL 时同一份 env 还指示 Bash/shell 走该发行版的原生 bash。
		BashEnv:    bashEnv(w.proxyAddr, w.proxyCACert, taskID, intent.ID),
		WorkingDir: runDir,
		MaxTurns:   turnBudget, // effort 档位（35/80/130），被管理员全局上限夹逼；仅本 run 有效
		// 墙钟预算,轮边界判,不打断半路;0 = 不限。有任务级 deadline 时夹逼到 min(自身预算,
		// 距 deadline 剩余),让本 run 在任务到点时自然进收尾(见 taskclock.go)。
		MaxDuration: maxDur,
		// 命中预算(轮次 OR 时长)→ SDK 跑一轮收尾(隐藏 Bash),把已识别的写回,避免烂尾。
		// clamped(被任务 deadline 夹逼)时用 PromptByReason:因超时=任务到点→任务超时词,
		// 因步数=夹逼窗口内步数先耗尽→回落 per-run 词。非 clamped 维持纯 per-run。
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. 单步内联上限收到 12000 字符(见 workerMaxOutputChars):
		// 一次 curl/扫描回显吃满 30000 字符会白占一个小工作窗的 1/3，溢出部分仍在
		// cmd-output/ 落盘、可续读。0 保持 SDK 默认以免影响其它 agent。
		ToolOutputDir:      cmdOutDir(runDir),
		MaxToolOutputChars: workerMaxOutputChars,
		Compaction:         workerCompactionConfig(effWindow), // long tool-heavy runs stay within the window
		Todos:              actool.NewTodoStore(),             // 会话级临时待办（TodoWrite），纯规划用，退出即丢
		SharedTasks:        ri.TaskProcesses,                  // 任务级后台进程（Bash background_scope="task"），跨意图共享
		NonStreaming:       w.nonStreaming(),                  // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:          w.maxTokens(),                     // 0 = 不发上限,由服务端默认值决定
	}
	// A Watchdog termination asks this run to settle instead of cancelling it.
	// The channel is per intent because one Worker serves several concurrent
	// worker slots; it is cleared as soon as this run returns.
	settleCh := make(chan string, 1)
	w.settleMu.Lock()
	if w.settleChs == nil {
		w.settleChs = map[int64]chan string{}
	}
	w.settleChs[intent.ID] = settleCh
	w.settleMu.Unlock()
	defer func() {
		w.settleMu.Lock()
		if w.settleChs[intent.ID] == settleCh {
			delete(w.settleChs, intent.ID)
		}
		w.settleMu.Unlock()
	}()
	opts.SettlementRequest = settleCh
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// 意图 / 启动指令 / 意图锚定资产已随 system prompt 下发（见上方 sysBody 组装）。
	// 这条启动 user 消息只承载【全局态势 overview】——可降级的了解大局信息，压掉无碍。
	// overview 罕见地 marshal 失败为空时，回退一句启动词，避免首轮出现空 user 消息。
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "开始执行 system 里领到的意图：只做它、只产生事实、assets、finding、做完即停。"
	}

	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, effWindow, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	if w.tx != nil {
		_ = s.Resume(opts.SessionID)
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "继续执行。"
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "继续执行上一次人工对话输入的新意图。不要重复已经完成的动作。"
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请立即按这条人工输入执行，完成后再根据上下文决定原任务是否需要继续。"
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n【人工对话输入的新意图】\n" + message +
				"\n\n请优先执行这条人工输入。"
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	return reason, tsx.Writes(), err
}
