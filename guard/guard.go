// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/norma/hook"
)

// executeExtraToolName is the SDK's deferred-tool invoker (actool.ExecuteExtraToolName).
// Redeclared here because guard must not import the tool package for one string.
const executeExtraToolName = "ExecuteExtraTool"

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	attribSince int64          // unix second the counts started covering (0 = never)
	reg         *hook.Registry
	interceptor Interceptor // optional; nil disables user-configured rules
	// assetRules supplies this task's asset block/allow rules (docs §4.5). nil =
	// no asset-level gating. Read per call, so a rule edit applies immediately.
	assetRules AssetInterceptHook
	// egressGuard holds this task's control ports; nil falls back to the shared one.
	egressGuard *egress.Guard
	// allowedLoopbackPorts reports the task's live pivot loopback ports. Only these
	// exact endpoints may bypass the host loopback refusal; block rules still apply.
	allowedLoopbackPorts func() map[int]struct{}
	// engagementReadOnly is the fail-closed policy for real tasks without an
	// authorization boundary. It blocks state-changing and channel-building tools.
	engagementReadOnly bool
	engagementReason   string
	// program is the task's ProgramProfile action policy: allowed categories and
	// those that require human approval. Read per call, so a reload applies.
	program db.ProgramProfile
	// stopCheck is the task-level emergency stop latch. It is read before every
	// other gate, including read-only tools: an operator who stops the task wants
	// no new action, not merely no target-affecting action.
	stopCheck func() (bool, string)
	// healthCheck reports an unreviewed business-health anomaly. It is consulted
	// only for actions that can change target state; a single anomaly asks for
	// review and pauses high-impact work without claiming causality.
	healthCheck func() (bool, string)
	// toolActionResolver classifies host/custom tools that are not in the static
	// switch. A non-empty category keeps a restricted profile from passing an
	// unknown tool through with no allowlist or approval decision.
	toolActionResolver func(tool string) (string, bool)
}

// readOnlyBlockedTools are state-changing or channel-building tools. Read-only
// recon/listing tools stay available so the agent can still report scope gaps.
var readOnlyBlockedTools = map[string]bool{
	"Bash": true, "shell_open": true, "shell_send": true, "shell_close": true,
	"python_exec": true,
	"ssh_exec":    true, "db_inspect": true, "tcp_send": true, "session_login": true, "credential_verify": true,
	"upload_probe": true, "injection_probe": true, "ssh_file_write": true, "ssh_process": true,
	"pivot_open": true, "pivot_bridge": true,
	"listener_start": true, "listener_send": true, "listener_stop": true,
	"nuclei": true,
	// Installing or editing a skill, custom tool or MCP server expands the tool
	// surface and must not be available to a read-only task.
	"create_skill": true, "update_skill_file": true,
	"create_custom_tool": true, "update_custom_tool": true,
	"create_mcp": true, "update_mcp": true,
	"delete_assets_by_host": true,
}

// readOnlyLocalTools are platform ledger tools that only read or write local
// state. programActionForTool returns no target category for them, so the
// read-only gate treats them as explicitly registered local work instead of
// unclassified tools. The registry stays narrow: a tool that is not listed here,
// not in localOnlyTools and not statically classified is refused.
var readOnlyLocalTools = map[string]bool{
	"record_coverage": true, "list_coverage": true, "list_capabilities": true,
	"ssrf_encode": true,
}

// delegatedEgressTools open no connection of their own. upload_probe and
// injection_probe call http_request and the SSH post-exploitation actions call
// ssh_exec, so the inner call performs the real egress and asset-scope check.
// Scanning their arguments as destinations would mistake payload text (cloud
// metadata addresses, file:// paths, uploaded file content) for a target and
// block the structured action before the inner gate ever runs. ssrf_encode is
// purely local construction and never dials.
var delegatedEgressTools = map[string]bool{
	"ssrf_encode": true, "upload_probe": true, "injection_probe": true,
	"ssh_file_write": true, "ssh_process": true,
}

// readOnlyClassified reports whether the guard can decide a tool's effect
// without the task resolver. A known target category counts, as does the
// explicit local bookkeeping registry; an empty category alone does not.
func readOnlyClassified(tool string, input []byte, unwrapped bool) bool {
	if IsLocalOnlyTool(tool) || readOnlyLocalTools[tool] {
		return true
	}
	return programActionForTool(tool, input, unwrapped) != ""
}

// SetEngagementPolicy applies the task's read-only engagement mode. The policy is
// evaluated on every PreToolUse call so a task reload cannot bypass it.
func (g *Guard) SetEngagementPolicy(readOnly bool, reason string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.engagementReadOnly = readOnly
	g.engagementReason = reason
	g.mu.Unlock()
}

// SetProgramProfile applies the task's action allowlist and approval requirements.
// It is separate from the read-only mode: a scoped real task can still restrict
// writes or require approval for scripts.
func (g *Guard) SetProgramProfile(profile db.ProgramProfile) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.program = profile
	g.mu.Unlock()
}

// SetStopCheck installs the task's emergency-stop latch. It is evaluated on every
// PreToolUse call, so a stop issued while a model turn is still generating blocks
// the next tool call without waiting for the turn to finish.
func (g *Guard) SetStopCheck(fn func() (bool, string)) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.stopCheck = fn
	g.mu.Unlock()
}

func (g *Guard) stopDecision() (bool, string) {
	if g == nil {
		return false, ""
	}
	g.mu.Lock()
	check := g.stopCheck
	g.mu.Unlock()
	if check == nil {
		return false, ""
	}
	stopped, reason := check()
	if !stopped {
		return false, ""
	}
	if strings.TrimSpace(reason) == "" {
		reason = "任务处于紧急停止状态"
	}
	return true, reason
}

// SetToolActionResolver classifies tools that have no static ProgramAction
// mapping, such as user-defined custom tools and host tools. It is read per call.
func (g *Guard) SetToolActionResolver(fn func(tool string) (string, bool)) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.toolActionResolver = fn
	g.mu.Unlock()
}

// SetBusinessHealthCheck installs the task's unreviewed business-health signal.
// The callback is read per call, so a check written after an anomaly is observed
// applies without rebuilding the task runtime.
func (g *Guard) SetBusinessHealthCheck(fn func() (bool, string)) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.healthCheck = fn
	g.mu.Unlock()
}

// healthDecision pauses only actions that can change the target or move data.
// Reads, authentication, pivot management, scripts and untrusted MCP calls keep
// their existing gates: their effect on the business surface cannot be classified
// here, and a health signal must not become a blanket denial. business_health
// itself always passes so the operator can review and resolve the anomaly.
func (g *Guard) healthDecision(tool string, input []byte, unwrapped bool) (bool, string) {
	if g == nil {
		return false, ""
	}
	g.mu.Lock()
	check := g.healthCheck
	g.mu.Unlock()
	if check == nil {
		return false, ""
	}
	blocked, reason := check()
	if !blocked || tool == "business_health" {
		return false, ""
	}
	switch programActionForTool(tool, input, unwrapped) {
	case db.ProgramActionWrite, db.ProgramActionIntrusive,
		db.ProgramActionPersistence, db.ProgramActionExfil:
		return true, "业务健康存在未复核异常：" + reason +
			"；先执行 business_health action=check 复核，写入 normal 后恢复高风险动作"
	}
	return false, ""
}

// Interceptor is the slice of intercept.Interceptor the guard actually uses.
// Declared as an interface so the gating logic (which rule reaches which call) can
// be tested without a database, and so a future interceptor variant needs no
// change here.
type Interceptor interface {
	IsToolEnabled(name string) bool
	Match(toolName string, input []byte) (intercept.Decision, bool)
	Judge(ctx context.Context, tool string, arguments json.RawMessage) (intercept.Decision, bool)
	Log(ctx context.Context, convID int64, dec intercept.Decision, toolName string, input []byte, status string)
	HandleAsk(ctx context.Context, convID int64, dec intercept.Decision, toolName string, input []byte) bool
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

// newGuard takes the interface so tests can supply a stub; NewWithInterceptor is
// the production entry point and keeps its concrete signature.
func newGuard(ic Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// A deferred MCP tool / custom tool arrives wrapped as ExecuteExtraTool. Every
	// rule below (and the LLM judge) must see the tool that will actually run, with
	// its real parameters — otherwise deferral is a free bypass. The audit log keeps
	// both names so a reviewer can see the wrapper too.
	innerName, innerInput, unwrapped := innerCall(ev.ToolName, ev.Input)

	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch innerName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(innerInput, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(innerInput, &in)
		cmd = in.Text
	}
	auditTool := innerName
	if unwrapped {
		auditTool = ev.ToolName + "→" + innerName
	}
	g.record(auditTool, "allow", "", cmd)

	// Emergency stop is the first gate: no new tool call of any kind may start
	// after the operator stops the task. This is what makes the stop effective
	// while a model turn is still streaming tool calls.
	if stopped, reason := g.stopDecision(); stopped {
		return g.block(auditTool, systemBlockMessage(reason), cmd)
	}

	// Engagement read-only gate: a real task without a company/CIDR/program scope
	// keeps its existing target data but cannot change state or build channels.
	if blocked, reason := g.readOnlyDecision(innerName, innerInput, unwrapped); blocked {
		return g.block(auditTool, systemBlockMessage(reason), cmd)
	}

	// Human dependency confirmation is a policy decision, not a bookkeeping write.
	// The calling model must not be able to clear a human dependency on its own:
	// route every confirmation through the operator approval queue.
	if innerName == "confirm_intent_dependency" {
		if g.interceptor == nil {
			return g.block(auditTool, systemBlockMessage("确认意图依赖需要人工审批，但当前运行未配置审批通道"), cmd)
		}
		// Respect an explicit deny rule before waiting on the operator. Otherwise a
		// denied call still blocks the worker for the full approval timeout.
		enabled := false
		if unwrapped {
			enabled = g.interceptor.IsToolEnabled(executeExtraToolName)
		} else {
			enabled = g.interceptor.IsToolEnabled(innerName)
		}
		if enabled {
			if rule, matched := g.interceptor.Match(innerName, innerInput); matched && rule.Action == "deny" {
				return g.block(auditTool, systemBlockMessage(rule.Message), cmd)
			}
		}
		dec := intercept.Decision{
			Action: "ask", Message: "确认意图依赖需要操作者批准",
			TimeoutEnabled: true, TimeoutSeconds: 60, TimeoutAction: "deny",
		}
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, innerName, innerInput) {
			return g.block(auditTool, systemBlockMessage("意图依赖的人工确认未通过（用户拒绝或审批超时）"), cmd)
		}
	}

	// Program action gate: AllowedActions restricts whole categories of target
	// effects; ApprovalRequired routes a category through the existing human
	// approval queue instead of silently allowing it.
	if blocked, reason := g.programDecision(ctx, innerName, innerInput, unwrapped); blocked {
		return g.block(auditTool, systemBlockMessage(reason), cmd)
	}

	// Unreviewed business-health anomaly: pause actions that can change the
	// target or move data, while leaving review and read-only work available.
	if blocked, reason := g.healthDecision(innerName, innerInput, unwrapped); blocked {
		return g.block(auditTool, systemBlockMessage(reason), cmd)
	}

	// Asset scope gate: refuse a request to an out-of-scope target (a global
	// .gov/.edu block, a task's explicit exclusion) at the tool boundary, not only
	// at insert_assets' input. This is what makes the block real for Bash/curl and
	// for a browser MCP tool. Tools that delegate to an inner http_request/ssh_exec
	// skip this outer scan: their arguments contain payload text, and the inner
	// call applies the same gate to the actual destination.
	if !delegatedEgressTools[innerName] {
		if ok, reason := g.assetGateDecision(innerName, innerInput); !ok {
			return g.block(auditTool, systemBlockMessage(reason), cmd)
		}
	}

	if unwrapped {
		ev.ToolName, ev.Input = innerName, innerInput
	}
	return g.applyIntercept(ctx, ev, unwrapped)
}

// readOnlyDecision reports whether the current engagement policy blocks a tool.
// Unknown or malformed methods fail closed for http_request.
func (g *Guard) readOnlyDecision(tool string, input []byte, unwrapped bool) (bool, string) {
	if g == nil {
		return false, ""
	}
	g.mu.Lock()
	readOnly, reason := g.engagementReadOnly, g.engagementReason
	resolver := g.toolActionResolver
	g.mu.Unlock()
	if !readOnly {
		return false, ""
	}
	if tool == "http_request" {
		var in struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(input, &in)
		switch strings.ToUpper(strings.TrimSpace(in.Method)) {
		case "", "GET", "HEAD", "OPTIONS":
		default:
			return true, "任务处于只读模式，http_request 仅允许 GET/HEAD/OPTIONS：" + reason
		}
	}
	if tool == "business_probe" {
		var in struct {
			Concurrent bool `json:"concurrent"`
			Cases      []struct {
				Method string `json:"method"`
			} `json:"cases"`
		}
		_ = json.Unmarshal(input, &in)
		for _, item := range in.Cases {
			switch strings.ToUpper(strings.TrimSpace(item.Method)) {
			case "", "GET", "HEAD", "OPTIONS":
			default:
				return true, "任务处于只读模式，business_probe 仅允许 GET/HEAD/OPTIONS：" + reason
			}
		}
		if in.Concurrent {
			return true, "任务处于只读模式，business_probe 不允许并发重放：" + reason
		}
	}
	if readOnlyBlockedTools[tool] {
		return true, "任务处于只读模式：" + reason
	}
	// MCP tools declare their effects outside this process; a read-only task cannot
	// verify that declaration, so the name prefix alone is enough to refuse them.
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(tool)), "mcp__") {
		return true, "只读模式下无法分类的工具被拒绝（" + reason + "）"
	}
	// Custom and host tools have no static name entry. The action resolver is the
	// only source that can positively classify them.
	if resolver != nil {
		if action, ok := resolver(tool); ok && action != "" {
			if action != db.ProgramActionRead {
				return true, "任务处于只读模式：" + reason
			}
			return false, ""
		}
	}
	if unwrapped {
		// A deferred MCP/custom tool is dispatched by a wrapper whose inner name
		// may not exist in the tool table. Without a positive read classification it
		// must not run in a read-only task.
		return true, "只读模式下无法分类的工具被拒绝（" + reason + "）"
	}
	// Known read-only recon and local bookkeeping tools keep their behavior; an
	// unknown name is exactly where a state-changing bypass would hide. A missing
	// resolver is therefore a refusal, not a pass.
	if readOnlyClassified(tool, input, false) {
		return false, ""
	}
	return true, "只读模式下无法分类的工具被拒绝（" + reason + "）"
}

// programDecision enforces ProgramProfile.AllowedActions / ApprovalRequired.
// Only known target-affecting tools get a category; bookkeeping tools and tools
// that never reach a target are left to the other gates. A deferred MCP/custom
// tool is category "mcp" because its effects cannot be classified here.
func (g *Guard) programDecision(ctx context.Context, tool string, input []byte, unwrapped bool) (bool, string) {
	if g == nil {
		return false, ""
	}
	g.mu.Lock()
	profile := g.program
	g.mu.Unlock()
	if profile.DryRun {
		action := g.effectiveProgramAction(profile, tool, input, unwrapped)
		if dryRunCleanupTool(tool) {
			return false, ""
		}
		if ok, reason := db.ProgramActionAllowed(profile, action); !ok {
			return true, reason
		}
	}
	if len(profile.AllowedActions) == 0 && len(profile.ApprovalRequired) == 0 &&
		len(profile.SensitiveTargets) == 0 {
		return false, ""
	}
	action := g.effectiveProgramAction(profile, tool, input, unwrapped)
	if action == "" {
		// The empty-profile case returned above, so this profile is restricted and
		// cannot authorize a tool with no category. Equal treatment for deferred and
		// plain tools closes the pass-through that used to apply to system tools the
		// resolver does not classify.
		if !readOnlyClassified(tool, input, unwrapped) {
			return true, "受限策略下无法分类的工具被拒绝"
		}
		return false, ""
	}
	if allowed, reason := db.ProgramActionAllowed(profile, action); !allowed {
		return true, reason
	}
	sensitive, sensitiveReason := sensitiveTargetNeedsApproval(profile, tool, input, action, unwrapped)
	if !db.ProgramActionNeedsApproval(profile, action) && !sensitive {
		return false, ""
	}
	if g.interceptor == nil {
		if sensitive && sensitiveReason != "" {
			return true, sensitiveReason + "；当前运行未配置审批通道"
		}
		return true, "动作类别 " + action + " 需要人工审批，但当前运行未配置审批通道"
	}
	if ctx.Err() != nil {
		return true, "工作已取消，动作类别 " + action + " 的审批未执行"
	}
	message := "ProgramProfile 要求审批动作类别 " + action
	if sensitive {
		message = sensitiveReason
	}
	dec := intercept.Decision{
		Action: "ask", Message: message,
		TimeoutEnabled: true, TimeoutSeconds: 60, TimeoutAction: "deny",
	}
	if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, tool, input) {
		return true, "动作类别 " + action + " 的人工审批未通过（用户拒绝或审批超时）"
	}
	// The approval can wait up to a minute. Re-read every live policy gate before
	// letting the call through: an approval obtained before an operator narrowed
	// the profile or stopped the task must not authorize a later call.
	if ok, reason := g.authorizationStillValid(tool, input, unwrapped, action, true); !ok {
		return true, "审批等待期间授权策略已变更：" + reason
	}
	return false, ""
}

// authorizationStillValid re-evaluates the live stop, read-only, action
// allowlist and approval gates. It runs after a human approval wait, when the
// policy that prompted the approval may no longer be current.
//
// programApproval says whether the human decision was requested by this action
// category's ProgramProfile approval. An approval obtained for another reason
// (an intercept rule) does not cover an approval requirement added while the
// dialog was open: the operator approved the call, not the new policy.
func (g *Guard) authorizationStillValid(tool string, input []byte, unwrapped bool, action string, programApproval bool) (bool, string) {
	if stopped, reason := g.stopDecision(); stopped {
		return false, reason
	}
	// A review may be recorded (or a new anomaly observed) while the approval
	// dialog is open. Re-check it before the approved call reaches the target.
	if blocked, reason := g.healthDecision(tool, input, unwrapped); blocked {
		return false, reason
	}
	if blocked, reason := g.readOnlyDecision(tool, input, unwrapped); blocked {
		return false, reason
	}
	// Asset rules can be edited while the approval dialog is open. The scope gate
	// runs before the intercept-rule approval, so without this re-check an approval
	// given under the old rules would let the call through to a target an operator
	// just blocked.
	if ok, reason := g.assetGateDecision(tool, json.RawMessage(input)); !ok {
		return false, reason
	}
	g.mu.Lock()
	profile := g.program
	g.mu.Unlock()
	if profile.DryRun {
		action := g.effectiveProgramAction(profile, tool, input, unwrapped)
		if !dryRunCleanupTool(tool) {
			if ok, reason := db.ProgramActionAllowed(profile, action); !ok {
				return false, reason
			}
		}
	}
	if action == "" {
		action = g.effectiveProgramAction(profile, tool, input, unwrapped)
	}
	if action == "" {
		restricted := len(profile.AllowedActions) > 0 || len(profile.ApprovalRequired) > 0 ||
			len(profile.SensitiveTargets) > 0
		if restricted && !readOnlyClassified(tool, input, unwrapped) {
			return false, "受限策略下无法分类的工具被拒绝"
		}
		return true, ""
	}
	if allowed, reason := db.ProgramActionAllowed(profile, action); !allowed {
		return false, reason
	}
	sensitive, sensitiveReason := sensitiveTargetNeedsApproval(profile, tool, input, action, unwrapped)
	if !programApproval && (db.ProgramActionNeedsApproval(profile, action) || sensitive) {
		if sensitive && sensitiveReason != "" {
			return false, sensitiveReason + "（审批等待期间新增）"
		}
		return false, "动作类别 " + action + " 在审批等待期间新增了人工审批要求，需要重新审批"
	}
	return true, ""
}

// dryRunCleanupTool keeps deliberate cleanup available in a dry-run task. It
// never creates a target-side resource; stopping a local listener or closing a
// channel is part of leaving the target as it was.
func dryRunCleanupTool(tool string) bool {
	switch tool {
	case "pivot_close", "listener_stop", "channel_state", "channel_register":
		return true
	}
	return false
}

// sensitiveTargetNeedsApproval reports whether a target-facing call falls under
// the profile's sensitive entries, or cannot be classified well enough to rule
// that out for a state-changing category. A sensitive match always needs an
// explicit human approval.
func sensitiveTargetNeedsApproval(profile db.ProgramProfile, tool string, input []byte, action string, unwrapped bool) (bool, string) {
	if len(profile.SensitiveTargets) == 0 {
		return false, ""
	}
	var host, rawURL string
	targets := []string{}
	unknown := unwrapped
	switch tool {
	case "http_request":
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &in) == nil {
			rawURL = in.URL
		}
	case "pivot_open":
		var in struct {
			Host      string `json:"host"`
			BridgeURL string `json:"bridge_url"`
		}
		if json.Unmarshal(input, &in) == nil {
			host, rawURL = in.Host, in.BridgeURL
		}
	case "ssh_exec", "db_inspect", "tcp_send":
		var in struct {
			Host   string `json:"host"`
			Target string `json:"target"`
		}
		if json.Unmarshal(input, &in) == nil {
			host = in.Host
			if host == "" {
				host = in.Target
			}
		}
	case "net_probe":
		var in struct {
			Targets []string `json:"targets"`
		}
		if json.Unmarshal(input, &in) == nil {
			targets = in.Targets
		}
	case "business_probe":
		var in struct {
			Cases []struct {
				URL string `json:"url"`
			} `json:"cases"`
		}
		if json.Unmarshal(input, &in) == nil {
			for _, item := range in.Cases {
				if strings.TrimSpace(item.URL) != "" {
					targets = append(targets, item.URL)
				}
			}
		}
		if len(targets) == 0 {
			unknown = true
		}
	case "Bash", "shell_open", "shell_send", "shell_close", "python_exec":
		unknown = true
	}
	known := host != "" || rawURL != ""
	if !known {
		for _, target := range targets {
			if strings.TrimSpace(target) != "" {
				known = true
				break
			}
		}
	}
	if known {
		if host != "" || rawURL != "" {
			if db.ProgramTargetMatches(profile.SensitiveTargets, host, rawURL) {
				return true, "目标命中 ProgramProfile sensitive_targets，需要明确审批"
			}
		}
		for _, target := range targets {
			if db.ProgramTargetMatches(profile.SensitiveTargets, target, "") {
				return true, "目标命中 ProgramProfile sensitive_targets，需要明确审批"
			}
		}
		return false, ""
	}
	if unknown {
		switch action {
		case db.ProgramActionWrite, db.ProgramActionIntrusive, db.ProgramActionScript,
			db.ProgramActionMCP, db.ProgramActionPersistence, db.ProgramActionExfil:
			return true, "工具无法在调用前确定目标，且任务配置了 sensitive_targets，需要明确审批"
		}
	}
	return false, ""
}

func businessProbeAction(input []byte) string {
	var in struct {
		Method      string   `json:"method"`
		Concurrent  bool     `json:"concurrent"`
		TestObjects []string `json:"test_objects"`
		Cases       []struct {
			Method string `json:"method"`
		} `json:"cases"`
	}
	_ = json.Unmarshal(input, &in)
	// A concurrent replay mutates shared business state; without a declared
	// authorized test object it must not pass a read-only action allowlist.
	if in.Concurrent {
		declared := false
		for _, object := range in.TestObjects {
			if strings.TrimSpace(object) != "" {
				declared = true
				break
			}
		}
		if !declared {
			return db.ProgramActionWrite
		}
	}
	isRead := func(method string) bool {
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case "", "GET", "HEAD", "OPTIONS":
			return true
		default:
			return false
		}
	}
	if len(in.Cases) > 0 {
		for _, item := range in.Cases {
			if !isRead(item.Method) {
				return db.ProgramActionWrite
			}
		}
		return db.ProgramActionRead
	}
	if isRead(in.Method) {
		return db.ProgramActionRead
	}
	return db.ProgramActionWrite
}

func programActionForTool(tool string, input []byte, unwrapped bool) string {
	if unwrapped || strings.HasPrefix(strings.ToLower(strings.TrimSpace(tool)), "mcp__") {
		return db.ProgramActionMCP
	}
	switch tool {
	case "Bash", "shell_open", "shell_send", "shell_close":
		return db.ProgramActionScript
	case "python_exec":
		// A plaintext secret in the environment is an authentication action, not
		// an ordinary script. Bash input cannot be classified reliably; it stays
		// under the script approval category.
		if hasPlaintextSecret(input) {
			return db.ProgramActionAuth
		}
		return db.ProgramActionScript
	case "credential_verify", "session_login":
		return db.ProgramActionAuth
	case "ssh_exec":
		// Password/private-key fields are accepted for compatibility, but they
		// route through the auth approval/allowlist instead of being treated as
		// an ordinary intrusive action. Prefer credential_id.
		if hasPlaintextSecret(input) {
			return db.ProgramActionAuth
		}
		return db.ProgramActionIntrusive
	case "db_inspect":
		// allow_write is the explicit declaration that SQL Server query mode may
		// execute at all. SQL Server has no read-only transaction, so the call is
		// classified as a write and enters the write allowlist/approval. An
		// undeclared call keeps the historical intrusive category; plaintext
		// credentials keep the auth category regardless.
		if hasPlaintextSecret(input) {
			return db.ProgramActionAuth
		}
		var in struct {
			AllowWrite bool `json:"allow_write"`
		}
		_ = json.Unmarshal(input, &in)
		if in.AllowWrite {
			return db.ProgramActionWrite
		}
		return db.ProgramActionIntrusive
	case "ssh_file_write":
		// Writing a file on the target can change state and, with plaintext
		// credentials, is also an authentication action.
		if hasPlaintextSecret(input) {
			return db.ProgramActionAuth
		}
		return db.ProgramActionWrite
	case "ssh_process":
		if hasPlaintextSecret(input) {
			return db.ProgramActionAuth
		}
		return db.ProgramActionIntrusive
	case "upload_probe", "injection_probe":
		if hasPlaintextSecret(input) {
			return db.ProgramActionAuth
		}
		if tool == "upload_probe" {
			return db.ProgramActionWrite
		}
		return db.ProgramActionIntrusive
	case "ssrf_encode":
		// Pure local construction: it builds candidate URLs and never dials.
		return db.ProgramActionRead
	case "pivot_bridge":
		// A bridge template is deployed on the target and keeps a durable access
		// path, so it belongs to the persistence category rather than plain
		// transport. pivot_open/listener_* remain transport because they only
		// create local forwarding or a local listener.
		return db.ProgramActionPersistence
	case "pivot_open", "listener_start", "listener_send", "listener_stop":
		return db.ProgramActionPivot
	case "create_skill", "update_skill_file", "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp":
		// Installing or editing a skill, tool or external server expands the
		// execution surface beyond the built-in tools; an mcp allowlist/approval
		// covers the platform-tool family as well.
		return db.ProgramActionMCP
	case "delete_assets_by_host":
		return db.ProgramActionWrite
	case "tcp_send", "nuclei", "ffuf", "wafw00f", "net_probe":
		return db.ProgramActionIntrusive
	case "http_request":
		var in struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(input, &in)
		switch strings.ToUpper(strings.TrimSpace(in.Method)) {
		case "", "GET", "HEAD", "OPTIONS":
			return db.ProgramActionRead
		default:
			return db.ProgramActionWrite
		}
	case "business_probe":
		return businessProbeAction(input)
	case "business_health":
		// The tool itself rejects anything except GET/HEAD; classify it so an
		// allowlist that excludes reads also excludes this nested probe.
		return db.ProgramActionRead
	case "response_diff", "web_recon", "WebFetch", "Read", "Grep", "Glob":
		return db.ProgramActionRead
	}
	return ""
}

// hasPlaintextSecret reports whether a tool input carries a password/private key
// field or an environment variable whose name looks secret-bearing. It does not
// decrypt or judge a credential_id; structured credentials stay in the vault.
func hasPlaintextSecret(input []byte) bool {
	var in map[string]any
	if err := json.Unmarshal(input, &in); err != nil {
		return false
	}
	for _, key := range []string{"password", "passwd", "private_key", "secret", "token"} {
		if value, ok := in[key].(string); ok && strings.TrimSpace(value) != "" {
			return true
		}
	}
	env, _ := in["env"].(map[string]any)
	for key, value := range env {
		lower := strings.ToLower(strings.TrimSpace(key))
		secretKey := strings.Contains(lower, "password") || strings.Contains(lower, "passwd") ||
			strings.Contains(lower, "secret") || strings.Contains(lower, "token") ||
			strings.Contains(lower, "api_key") || strings.Contains(lower, "apikey") ||
			strings.Contains(lower, "private_key")
		if !secretKey {
			continue
		}
		if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
			return true
		}
	}
	return false
}

// effectiveProgramAction upgrades an out-of-scope HTTP write to exfil. The
// default write category covers target-side changes; sending a request body to a
// host outside the authorized scope moves data across the boundary, so an exfil
// allowlist/approval applies. An empty scope keeps the ordinary write category
// because there is no boundary to compare against.
func (g *Guard) effectiveProgramAction(profile db.ProgramProfile, tool string, input []byte, unwrapped bool) string {
	action := programActionForTool(tool, input, unwrapped)
	if action == "" && g != nil {
		g.mu.Lock()
		resolve := g.toolActionResolver
		g.mu.Unlock()
		if resolve != nil {
			if resolved, ok := resolve(tool); ok {
				action = resolved
			}
		}
	}
	if action != db.ProgramActionWrite || tool != "http_request" || len(profile.Scope) == 0 {
		return action
	}
	var in struct {
		URL    string          `json:"url"`
		Method string          `json:"method"`
		Body   string          `json:"body"`
		JSON   json.RawMessage `json:"json"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return action
	}
	switch strings.ToUpper(strings.TrimSpace(in.Method)) {
	case "POST", "PUT", "PATCH":
	default:
		return action
	}
	if strings.TrimSpace(in.Body) == "" && len(in.JSON) == 0 {
		return action
	}
	if allowed, _ := db.ProgramScopeAllows(profile, "", in.URL); !allowed {
		return db.ProgramActionExfil
	}
	return action
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
//
// unwrapped means ev.ToolName is an INNER tool reached through ExecuteExtraTool
// (an MCP server tool or a deferred custom tool). Those names are never in the
// user's enabled-tools list — that list is a set of eight built-in names — so the
// normal "is this tool in the intercept scope?" gate would drop every deferred tool
// on the floor: the wrapper was reviewed, the thing that actually ran was not.
// For an unwrapped call the scope question is therefore asked about the WRAPPER
// (was ExecuteExtraTool itself switched off?) and, when it is on, the inner call
// always enters rule matching + the judge.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event, unwrapped bool) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if unwrapped {
		if !g.interceptor.IsToolEnabled(executeExtraToolName) {
			return hook.Result{} // the user turned the deferred-tool surface off entirely
		}
	} else if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		// An approval is not a permanent grant. The wait may outlast the policy
		// (or emergency stop) it was requested under, so re-check before running.
		if ok, reason := g.authorizationStillValid(ev.ToolName, ev.Input, unwrapped, "", false); !ok {
			return g.block(ev.ToolName, systemBlockMessage("审批等待期间授权策略已变更："+reason), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an EdgeRunner platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit rows store the redacted reason without the tool result framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var (
	reBlocked   = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|captcha|denied)\b`)
	reRateLimit = regexp.MustCompile(`(?i)\b(429|rate.?limit|too many requests|慢一点|限速)\b`)
	// rePlatformBlocked spots ARTEX's own refusal text (see systemBlockMessage and
	// traffic's synthetic egress 403) so it is never attributed to the target.
	rePlatformBlocked = regexp.MustCompile(`ARTEX ?平台管控`)
	// reHTTPStatusLine matches the first line of http_request's formatted result.
	reHTTPStatusLine = regexp.MustCompile(`(?m)^HTTP\s+([1-5]\d\d)\b`)
	// reChallengeMarker matches provider challenge pages. It is checked only with
	// a 403/502/503 status so a normal page mentioning "captcha" is not counted.
	reChallengeMarker = regexp.MustCompile(`(?i)(just a moment|cf-chl|challenge-platform|attention required|incapsula incident id|request unsuccessful\. incapsula|enable javascript and cookies to continue|ddos protection by|please verify you are a human|awswaf)`)
)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF. The counts are surfaced through graph_overview
// (guard_attributions) so the planner can slow down on a rate-limited target.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if name, _, unwrapped := innerCall(ev.ToolName, ev.Input); unwrapped {
		ev.ToolName = name
	}
	// A platform refusal (the asset scope gate above, or a task exclusion) is NOT
	// the target defending itself. Counting it as blocked/waf would tell the
	// planner "the site is fighting back, change technique" when what actually
	// happened is that EdgeRunner stopped the call — the wrong lesson entirely.
	if rePlatformBlocked.Match(ev.Result) {
		return hook.Result{}
	}
	var class string
	switch ev.ToolName {
	case "Bash":
		class = classifyBashAttribution(ev.Result, ev.IsError)
	case "http_request":
		class = classifyHTTPAttribution(ev.Result)
	case "response_diff":
		class = classifyDiffAttribution(ev.Result)
	default:
		return hook.Result{}
	}
	if class == "" {
		return hook.Result{}
	}
	g.mu.Lock()
	g.attrib[class]++
	if class == "blocked" {
		g.attrib["waf"]++
	}
	// Guard attributions exist to inform pacing, so a bounded window is enough:
	// counters from a 6-hour-old run say nothing about the current target state.
	// "since" is the process-relative second the counts started covering.
	if g.attribSince == 0 {
		g.attribSince = time.Now().Unix()
	}
	g.mu.Unlock()
	return hook.Result{}
}

func classifyBashAttribution(result []byte, isError bool) string {
	switch {
	case reRateLimit.Match(result):
		return "rate_limited"
	case reBlocked.Match(result):
		return "blocked"
	case isError:
		return "error"
	}
	return "ok"
}

// classifyHTTPAttribution reads http_request's formatted "HTTP <code>" line.
// Only target-side 403/429 (and challenge pages behind 403/502/503) count; a
// successful response is left out so the existing Bash-derived totals are not
// diluted by every ordinary HTTP call.
func classifyHTTPAttribution(result []byte) string {
	match := reHTTPStatusLine.FindSubmatch(result)
	if len(match) < 2 {
		return ""
	}
	switch string(match[1]) {
	case "429":
		return "rate_limited"
	case "403":
		return "blocked"
	case "502", "503":
		if reChallengeMarker.Match(result) {
			return "blocked"
		}
	}
	return ""
}

// classifyDiffAttribution reads response_diff's structured status_diff. Body
// challenge markers are not available in the diff output, so status is the
// signal here.
func classifyDiffAttribution(result []byte) string {
	var out struct {
		StatusDiff *struct {
			A int `json:"a"`
			B int `json:"b"`
		} `json:"status_diff"`
	}
	if json.Unmarshal(result, &out) != nil || out.StatusDiff == nil {
		return ""
	}
	for _, status := range []int{out.StatusDiff.A, out.StatusDiff.B} {
		switch status {
		case 429:
			return "rate_limited"
		case 403:
			return "blocked"
		}
	}
	return ""
}

// Attributions returns failure-attribution counts (Observer / G5): ok / error /
// blocked / waf / rate_limited. This is the G5 observer's output — it was
// collected but never read, so the planner had no way to notice a target that
// keeps answering 403/429.
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// RecordAudit appends an external security event to the audit log.
func (g *Guard) RecordAudit(tool, action, reason, cmd string) {
	if g == nil {
		return
	}
	g.record(tool, action, reason, cmd)
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
