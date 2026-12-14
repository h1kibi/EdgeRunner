package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var engagementWindowPattern = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

// EngagementType distinguishes how a task gets its target and authorization.
type EngagementType string

const (
	EngagementBenchmark EngagementType = "benchmark"
	EngagementSRC       EngagementType = "src"
	EngagementInternal  EngagementType = "internal"
	EngagementAD        EngagementType = "ad"
	EngagementCloud     EngagementType = "cloud"
	EngagementMobile    EngagementType = "mobile"
	EngagementBinary    EngagementType = "binary"
	EngagementWhitebox  EngagementType = "whitebox"
)

// RealTaskReadOnlyReason is the fail-closed explanation shown to the operator
// and the agent when a real engagement has no company, CIDR, or program scope.
const RealTaskReadOnlyReason = "真实任务缺少 company/scope/授权边界，已进入只读模式"

// Program action categories. They classify tool calls for AllowedActions and
// ApprovalRequired. A policy with an empty AllowedActions list permits every
// category; ApprovalRequired still asks for the listed ones.
const (
	ProgramActionRead        = "read"
	ProgramActionWrite       = "write"
	ProgramActionAuth        = "auth"
	ProgramActionPivot       = "pivot"
	ProgramActionIntrusive   = "intrusive"
	ProgramActionScript      = "script"
	ProgramActionMCP         = "mcp"
	ProgramActionPersistence = "persistence"
	ProgramActionExfil       = "exfil"
)

var programActionNames = map[string]bool{
	ProgramActionRead: true, ProgramActionWrite: true, ProgramActionAuth: true,
	ProgramActionPivot: true, ProgramActionIntrusive: true, ProgramActionScript: true,
	ProgramActionMCP: true, ProgramActionPersistence: true, ProgramActionExfil: true,
}

const (
	// ScopeModeInherit preserves the historical rule: a real task with a
	// company, authorized CIDR, or program scope is executable; otherwise it is
	// read-only. It is the default for existing tasks.
	ScopeModeInherit = "inherit"
	// ScopeModeOpen explicitly allows a real task without a program scope. The
	// operator must choose it; it is never inferred from target content.
	ScopeModeOpen = "open"
	// ScopeModeFailClosed requires company/CIDR/scope and never falls back to
	// the legacy open behavior.
	ScopeModeFailClosed = "fail_closed"
)

// ProgramProfile is the non-secret engagement metadata. It describes a program's
// scope, pacing window, allowed services and action approvals; it never carries
// tokens or platform API secrets.
type ProgramProfile struct {
	Platform string `json:"platform,omitempty"`
	Handle   string `json:"handle,omitempty"`
	// ScopeMode selects the empty-scope semantics explicitly (inherit/open/
	// fail_closed). Empty normalizes to inherit for historical profiles.
	ScopeMode string   `json:"scope_mode,omitempty"`
	Scope     []string `json:"scope,omitempty"`
	Excluded  []string `json:"excluded,omitempty"`
	// SensitiveTargets are explicitly named hosts/CIDRs/URL prefixes. A matching
	// target needs explicit human approval even when its action category is
	// otherwise allowed.
	SensitiveTargets []string `json:"sensitive_targets,omitempty"`
	Services         []string `json:"services,omitempty"`
	AllowedActions   []string `json:"allowed_actions,omitempty"`
	ApprovalRequired []string `json:"approval_required,omitempty"`
	EmergencyContact string   `json:"emergency_contact,omitempty"`
	RPS              int      `json:"rps,omitempty"`
	WindowStart      string   `json:"window_start,omitempty"`
	WindowEnd        string   `json:"window_end,omitempty"`
	MaxConcurrency   int      `json:"max_concurrency,omitempty"`
	DryRun           bool     `json:"dry_run,omitempty"`
	XBugBounty       bool     `json:"x_bug_bounty,omitempty"`
}

// NormalizeEngagementType validates one task engagement label. Empty defaults to
// benchmark so existing task-creation callers keep their behavior.
func NormalizeEngagementType(value string) (EngagementType, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return EngagementBenchmark, nil
	}
	switch EngagementType(value) {
	case EngagementBenchmark, EngagementSRC, EngagementInternal, EngagementAD,
		EngagementCloud, EngagementMobile, EngagementBinary, EngagementWhitebox:
		return EngagementType(value), nil
	default:
		return "", fmt.Errorf("unsupported engagement type %q", value)
	}
}

// ValidateProgramProfile validates and normalizes pacing and scope metadata.
func ValidateProgramProfile(profile ProgramProfile) (ProgramProfile, error) {
	profile.Platform = strings.TrimSpace(profile.Platform)
	profile.Handle = strings.TrimSpace(profile.Handle)
	profile.ScopeMode = strings.ToLower(strings.TrimSpace(profile.ScopeMode))
	if profile.ScopeMode == "" {
		profile.ScopeMode = ScopeModeInherit
	}
	switch profile.ScopeMode {
	case ScopeModeInherit, ScopeModeOpen, ScopeModeFailClosed:
	default:
		return ProgramProfile{}, fmt.Errorf("scope_mode must be inherit, open or fail_closed")
	}
	profile.Scope = cleanScopeValues(profile.Scope)
	profile.Excluded = cleanScopeValues(profile.Excluded)
	if err := validateProgramScopeValues("scope", profile.Scope); err != nil {
		return ProgramProfile{}, err
	}
	if err := validateProgramScopeValues("excluded", profile.Excluded); err != nil {
		return ProgramProfile{}, err
	}
	profile.SensitiveTargets = cleanScopeValues(profile.SensitiveTargets)
	if err := validateProgramScopeValues("sensitive_targets", profile.SensitiveTargets); err != nil {
		return ProgramProfile{}, err
	}
	services, err := normalizeProgramServices(profile.Services)
	if err != nil {
		return ProgramProfile{}, err
	}
	profile.Services = services
	actions, err := normalizeProgramActions(profile.AllowedActions)
	if err != nil {
		return ProgramProfile{}, err
	}
	profile.AllowedActions = actions
	approval, err := normalizeProgramActions(profile.ApprovalRequired)
	if err != nil {
		return ProgramProfile{}, err
	}
	if len(actions) > 0 {
		allowed := make(map[string]bool, len(actions))
		for _, action := range actions {
			allowed[action] = true
		}
		for _, action := range approval {
			if !allowed[action] {
				return ProgramProfile{}, fmt.Errorf("approval_required action %q is not in allowed_actions", action)
			}
		}
	}
	profile.ApprovalRequired = approval
	profile.EmergencyContact = strings.TrimSpace(profile.EmergencyContact)
	if len([]rune(profile.EmergencyContact)) > 200 {
		return ProgramProfile{}, errors.New("program emergency_contact is too long (maximum 200 characters)")
	}
	if profile.DryRun {
		// Dry-run is enforced as a read-only profile: every target-affecting
		// category (write/auth/intrusive/script/mcp/persistence/exfil/pivot) is
		// closed. This is a real downgrade, not a label: the guard re-checks it on
		// every tool call and after any approval wait.
		profile.AllowedActions = []string{ProgramActionRead}
	}
	profile.WindowStart = strings.TrimSpace(profile.WindowStart)
	profile.WindowEnd = strings.TrimSpace(profile.WindowEnd)

	if profile.RPS == 0 {
		profile.RPS = 1
	} else if profile.RPS < 0 || profile.RPS > 100 {
		return ProgramProfile{}, errors.New("program rps must be between 1 and 100")
	}
	if profile.MaxConcurrency == 0 {
		profile.MaxConcurrency = 2
	} else if profile.MaxConcurrency < 0 || profile.MaxConcurrency > 32 {
		return ProgramProfile{}, errors.New("program max_concurrency must be between 1 and 32")
	}
	start, err := normalizeWindow(profile.WindowStart, "window_start")
	if err != nil {
		return ProgramProfile{}, err
	}
	end, err := normalizeWindow(profile.WindowEnd, "window_end")
	if err != nil {
		return ProgramProfile{}, err
	}
	if start != nil && end != nil && !start.Before(*end) {
		return ProgramProfile{}, errors.New("program window_start must be before window_end")
	}
	return profile, nil
}

const (
	maxProgramScopeEntries   = 200
	maxProgramScopeValueRune = 512
)

func cleanScopeValues(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func validateProgramScopeValues(field string, values []string) error {
	if len(values) > maxProgramScopeEntries {
		return fmt.Errorf("program %s has too many entries (maximum %d)", field, maxProgramScopeEntries)
	}
	for _, value := range values {
		if len([]rune(value)) > maxProgramScopeValueRune {
			return fmt.Errorf("program %s entry is too long (maximum %d characters)", field, maxProgramScopeValueRune)
		}
	}
	return nil
}

func normalizeWindow(value, field string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	if !engagementWindowPattern.MatchString(value) {
		return nil, fmt.Errorf("%s must use HH:MM", field)
	}
	parsed, err := time.Parse("15:04", value)
	if err != nil {
		return nil, fmt.Errorf("%s must use HH:MM", field)
	}
	return &parsed, nil
}

// ScopeConfigured reports whether the program profile carries any scope. Platform
// and handle are metadata, not authorization evidence.
func (p ProgramProfile) ScopeConfigured() bool {
	return len(p.Scope) > 0
}

// TaskReadOnly decides the fail-closed mode for a task. Benchmarks keep their
// existing behavior; real engagements need a company, authorized CIDR, or program
// scope before any state-changing tool is allowed.
func TaskReadOnly(engagementType EngagementType, companyIDs []int64, authorizedCIDRs []string, profile ProgramProfile) (bool, string) {
	normalized, err := NormalizeEngagementType(string(engagementType))
	if err != nil {
		return true, RealTaskReadOnlyReason
	}
	if normalized == EngagementBenchmark {
		return false, ""
	}
	if profile.ScopeMode == ScopeModeOpen {
		return false, ""
	}
	if len(companyIDs) > 0 || len(authorizedCIDRs) > 0 || profile.ScopeConfigured() {
		return false, ""
	}
	return true, RealTaskReadOnlyReason
}

// programServicePorts maps service names to their conventional TCP ports. A
// numeric selector matches the port directly; scheme names are a convenience.
var programServicePorts = map[string][]int{
	"http": {80}, "https": {443}, "ssh": {22}, "ftp": {21}, "telnet": {23},
	"smtp": {25, 465, 587}, "dns": {53}, "smb": {445}, "rdp": {3389},
	"mssql": {1433}, "mysql": {3306}, "postgres": {5432}, "postgresql": {5432},
	"redis": {6379}, "ldap": {389, 636}, "kerberos": {88}, "winrm": {5985, 5986},
	"mongodb": {27017}, "elasticsearch": {9200}, "kafka": {9092},
}

func normalizeProgramServices(values []string) ([]string, error) {
	out := cleanScopeValues(values)
	if len(out) > maxProgramScopeEntries {
		return nil, fmt.Errorf("program services has too many entries (maximum %d)", maxProgramScopeEntries)
	}
	for _, value := range out {
		if _, ok := programServicePorts[strings.ToLower(value)]; ok || value == "*" {
			continue
		}
		port := strings.TrimSpace(value)
		if slash := strings.IndexByte(port, '/'); slash >= 0 {
			proto := strings.ToLower(strings.TrimSpace(port[slash+1:]))
			if proto != "tcp" && proto != "udp" {
				return nil, fmt.Errorf("program service %q has an unsupported protocol", value)
			}
			port = strings.TrimSpace(port[:slash])
		}
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return nil, fmt.Errorf("program service %q must be a known service name, a port, or port/tcp", value)
		}
	}
	return out, nil
}

func normalizeProgramActions(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		action := strings.ToLower(strings.TrimSpace(raw))
		if action == "" {
			continue
		}
		if !programActionNames[action] {
			return nil, fmt.Errorf("unsupported program action %q", action)
		}
		if seen[action] {
			continue
		}
		seen[action] = true
		out = append(out, action)
	}
	return out, nil
}

// ProgramServiceAllowed reports whether a destination port is inside the
// program's service allowlist. An empty list leaves the service unrestricted.
func ProgramServiceAllowed(profile ProgramProfile, port int) (bool, string) {
	if len(profile.Services) == 0 {
		return true, ""
	}
	for _, value := range profile.Services {
		if value == "*" {
			return true, ""
		}
		if ports, ok := programServicePorts[strings.ToLower(value)]; ok {
			for _, allowed := range ports {
				if allowed == port {
					return true, ""
				}
			}
			continue
		}
		text := strings.TrimSpace(value)
		if slash := strings.IndexByte(text, '/'); slash >= 0 {
			text = strings.TrimSpace(text[:slash])
		}
		if number, err := strconv.Atoi(text); err == nil && number == port {
			return true, ""
		}
	}
	return false, fmt.Sprintf("目标端口 %d 不在 ProgramProfile services 内", port)
}

func parseProgramWindow(value string) (int, bool) {
	if len(value) != 5 || value[2] != ':' {
		return 0, false
	}
	hour, errHour := strconv.Atoi(value[:2])
	minute, errMinute := strconv.Atoi(value[3:])
	if errHour != nil || errMinute != nil || hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return 0, false
	}
	return hour*60 + minute, true
}

// ProgramWindowAllows checks the local clock against the program window. A
// one-sided window means "after start" or "before end".
func ProgramWindowAllows(profile ProgramProfile, now time.Time) (bool, string) {
	if profile.WindowStart == "" && profile.WindowEnd == "" {
		return true, ""
	}
	local := now.Local()
	minute := local.Hour()*60 + local.Minute()
	start, hasStart := parseProgramWindow(profile.WindowStart)
	end, hasEnd := parseProgramWindow(profile.WindowEnd)
	if hasStart && hasEnd {
		if minute < start || minute >= end {
			return false, fmt.Sprintf("当前时间 %s 不在授权时间窗 %s-%s 内", local.Format("15:04"), profile.WindowStart, profile.WindowEnd)
		}
		return true, ""
	}
	if hasStart && minute < start {
		return false, fmt.Sprintf("当前时间 %s 早于授权时间窗起点 %s", local.Format("15:04"), profile.WindowStart)
	}
	if hasEnd && minute >= end {
		return false, fmt.Sprintf("当前时间 %s 已达授权时间窗终点 %s", local.Format("15:04"), profile.WindowEnd)
	}
	return true, ""
}

// ProgramActionAllowed reports whether the profile permits an action category.
// An empty AllowedActions list permits every category.
func ProgramActionAllowed(profile ProgramProfile, action string) (bool, string) {
	if profile.DryRun {
		if action == ProgramActionRead || action == "" {
			// Empty means the tool has no target-effect category (a local graph
			// or ledger write). Dry-run keeps those available for findings,
			// cleanup and audit; only categorized target actions are closed.
			return true, ""
		}
		return false, fmt.Sprintf("ProgramProfile dry_run 只允许只读动作；动作类别 %q 被拒绝", action)
	}
	if action == "" || len(profile.AllowedActions) == 0 {
		return true, ""
	}
	for _, allowed := range profile.AllowedActions {
		if allowed == action {
			return true, ""
		}
	}
	return false, fmt.Sprintf("动作类别 %q 不在 ProgramProfile allowed_actions 内", action)
}

// ProgramActionNeedsApproval reports whether an action must be approved by a
// human before execution.
func ProgramActionNeedsApproval(profile ProgramProfile, action string) bool {
	if action == "" {
		return false
	}
	for _, required := range profile.ApprovalRequired {
		if required == action {
			return true
		}
	}
	return false
}

// ProgramWorkerLimit clamps a task's worker slots to MaxConcurrency. It is the
// enforceable concurrency bound; individual requests inside one tool call are not
// separately throttled.
func ProgramWorkerLimit(profile ProgramProfile, workers int) int {
	if workers <= 0 {
		return workers
	}
	if profile.MaxConcurrency > 0 && profile.MaxConcurrency < workers {
		return profile.MaxConcurrency
	}
	return workers
}

// SetTaskProgramProfileWithChange replaces the task's ProgramProfile and records
// one auditable change. The read-only flag is recomputed in the same transaction
// from the persisted engagement, company and authorized CIDRs, so a policy edit
// cannot leave execution mode and the authorization boundary disagreeing.
func (s *DB) SetTaskProgramProfileWithChange(taskID int64, profile ProgramProfile, operator, reason string) (*Task, error) {
	if s == nil || taskID <= 0 {
		return nil, errors.New("task program profile requires a task id")
	}
	operator = strings.TrimSpace(operator)
	if operator == "" {
		operator = "console"
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("变更任务执行策略必须填写原因")
	}
	var normalized ProgramProfile
	if profile.IsEmpty() {
		normalized = ProgramProfile{}
	} else {
		var err error
		normalized, err = ValidateProgramProfile(profile)
		if err != nil {
			return nil, err
		}
	}

	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	var engagement string
	var companyID *int64
	var rawProfile []byte
	if err := tx.QueryRow(`SELECT engagement_type, company_id, program_profile
FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).
		Scan(&engagement, &companyID, &rawProfile); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("task not found")
		}
		return nil, err
	}
	before := ProgramProfile{}
	if len(rawProfile) > 0 {
		if err := json.Unmarshal(rawProfile, &before); err != nil {
			return nil, fmt.Errorf("读取原任务执行策略失败：%w", err)
		}
	}

	cidrRows, err := tx.Query(`SELECT cidr::text FROM task_authorized_cidrs WHERE task_id=$1 ORDER BY cidr`, taskID)
	if err != nil {
		return nil, err
	}
	authorizedCIDRs := []string{}
	for cidrRows.Next() {
		var text string
		if err := cidrRows.Scan(&text); err != nil {
			cidrRows.Close()
			return nil, err
		}
		authorizedCIDRs = append(authorizedCIDRs, text)
	}
	if err := cidrRows.Close(); err != nil {
		return nil, err
	}
	if err := cidrRows.Err(); err != nil {
		return nil, err
	}

	var companyIDs []int64
	if companyID != nil {
		companyIDs = []int64{*companyID}
	}
	readOnly, readOnlyReason := TaskReadOnly(EngagementType(engagement), companyIDs, authorizedCIDRs, normalized)
	normalizedJSON, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE tasks SET program_profile=$2::jsonb, read_only=$3, read_only_reason=$4
WHERE id=$1`, taskID, string(normalizedJSON), readOnly, readOnlyReason); err != nil {
		return nil, err
	}

	beforeJSON, err := json.Marshal(before)
	if err != nil {
		return nil, err
	}
	if string(beforeJSON) != string(normalizedJSON) {
		if _, err := recordTaskPolicyChange(tx, taskID, "program_profile", operator, reason,
			[]string{string(beforeJSON)}, []string{string(normalizedJSON)}); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetTask(taskID)
}

// GetTaskProgramProfile reads only the policy JSON for outbound checks. It is a
// narrow query because egress runs it on every forwarded request.
func (s *DB) GetTaskProgramProfile(taskID int64) (ProgramProfile, error) {
	if s == nil || taskID <= 0 {
		return ProgramProfile{}, nil
	}
	var raw []byte
	if err := s.DB.QueryRow(`SELECT program_profile FROM tasks WHERE id=$1`, taskID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProgramProfile{}, nil
		}
		return ProgramProfile{}, err
	}
	var profile ProgramProfile
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &profile); err != nil {
			return ProgramProfile{}, err
		}
	}
	return profile, nil
}

func (p ProgramProfile) IsEmpty() bool {
	return p.Platform == "" && p.Handle == "" &&
		(p.ScopeMode == "" || p.ScopeMode == ScopeModeInherit) &&
		len(p.Scope) == 0 && len(p.Excluded) == 0 && len(p.SensitiveTargets) == 0 &&
		len(p.Services) == 0 && len(p.AllowedActions) == 0 && len(p.ApprovalRequired) == 0 &&
		p.EmergencyContact == "" && p.RPS == 0 && p.WindowStart == "" && p.WindowEnd == "" &&
		p.MaxConcurrency == 0 && !p.DryRun && !p.XBugBounty
}

// ProgramEnforcement is one execution channel's enforced controls. Status is
// "enforced" when destination, pacing and action gates apply end to end,
// "partial" when only the tool-level action category applies, and "unavailable"
// when the guard cannot inspect the channel's network or side effects.
type ProgramEnforcement struct {
	Status   string   `json:"status"`
	Controls []string `json:"controls"`
	Note     string   `json:"note,omitempty"`
}

// Enforcement reports what the runtime can actually enforce for each channel.
// The operator-facing profile and planner projection show this instead of
// claiming every channel is fully rate-limited and audited.
func (p ProgramProfile) Enforcement() map[string]ProgramEnforcement {
	enforced := func(controls ...string) ProgramEnforcement {
		return ProgramEnforcement{Status: "enforced", Controls: controls}
	}
	partial := func(note string, controls ...string) ProgramEnforcement {
		return ProgramEnforcement{Status: "partial", Controls: controls, Note: note}
	}
	return map[string]ProgramEnforcement{
		"native_http": enforced("scope", "excluded", "sensitive_targets", "services", "rps", "window",
			"allowed_actions", "approval_required", "redirect_recheck", "resolved_ip_recheck"),
		"pivot": enforced("scope", "excluded", "sensitive_targets", "services", "rps", "window",
			"allowed_actions", "approval_required", "verify_target", "resolved_ip_recheck"),
		"auth": enforced("credential_matrix", "lockout_budget", "network_zone", "sensitive_targets", "rps", "window"),
		// Database engines differ in what the server can enforce. PostgreSQL and
		// MySQL reject writes inside their read-only transactions; SQL Server has
		// no read-only transaction, so its query mode depends on the explicit
		// allow_write declaration and the write action approval instead.
		"database_postgres": enforced("read_only_transaction", "allowed_actions", "approval_required"),
		"database_mysql":    enforced("read_only_transaction", "allowed_actions", "approval_required"),
		"database_mssql": {
			Status:   "unavailable",
			Controls: []string{"allowed_actions", "approval_required"},
			Note:     "SQL Server无只读事务，query模式需显式 allow_write并按写动作审批",
		},
		"script": partial("仅执行动作类别与工具级拦截；命令内的任意网络目标、速率和时间窗无法逐请求检查",
			"allowed_actions", "approval_required", "asset_intercept", "egress_agent_env"),
		"external_process": partial("MCP 或自定义工具启动的外部进程不在本进程网络栈内，无法逐请求限速或复核目的地",
			"allowed_actions", "approval_required"),
		"mcp": partial("只按工具名与动作类别审批；MCP 服务内部网络请求无法逐请求检查",
			"allowed_actions", "approval_required", "untrusted_output"),
		"custom_tool": partial("只按工具名与动作类别审批；自定义工具内部网络请求无法逐请求检查",
			"allowed_actions", "approval_required", "untrusted_output"),
		"listener": partial("本地监听器可启停并登记清理，但目标回连后的流量速率由目标侧决定",
			"allowed_actions", "approval_required", "channel_cleanup"),
	}
}

// ProgramScopeAllows applies the program's scope/excluded lists to one target.
// An empty scope means no program-level restriction; excluded always wins. It is
// deliberately fail-closed for malformed entries and CIDR-vs-domain mismatches.
func ProgramScopeAllows(profile ProgramProfile, host, rawURL string) (bool, string) {
	host = normalizeScopeHost(host, rawURL)
	if host == "" {
		if len(profile.Scope) > 0 || len(profile.Excluded) > 0 {
			return false, "目标主机为空，无法匹配 ProgramProfile scope"
		}
		return true, ""
	}
	// Exclusions keep the broader legacy reading of a plain domain: a host and
	// its subdomains. Narrowing an exclusion is the unsafe direction; the scope
	// expansion fixed here applied only to explicitly authorized targets.
	if programScopeMatches(profile.Excluded, host, true) {
		return false, "目标命中 ProgramProfile excluded"
	}
	if len(profile.Scope) > 0 && !programScopeMatches(profile.Scope, host, false) {
		return false, "目标不在 ProgramProfile scope 内"
	}
	return true, ""
}

// ProgramTargetMatches reports whether host/rawURL falls under one of the
// profile's named sensitive entries. A plain domain covers its subdomains, which
// is the conservative reading for a review requirement.
func ProgramTargetMatches(entries []string, host, rawURL string) bool {
	if len(entries) == 0 {
		return false
	}
	host = normalizeScopeHost(host, rawURL)
	if host == "" {
		return false
	}
	return programScopeMatches(entries, host, true)
}

// ProgramAddressScopeAllows applies the profile's address entries to one
// resolved IP. Domain entries govern the hostname and are ignored here. An
// excluded address always wins; a scope that carries address entries requires
// every dialed address to fall inside one of them, while a scope with only
// domain entries leaves the resolved address unconstrained.
func ProgramAddressScopeAllows(profile ProgramProfile, ip net.IP) (bool, string) {
	if ip == nil {
		return false, "目标地址为空，无法匹配 ProgramProfile scope"
	}
	if matched, _ := scopeAddressMatch(profile.Excluded, ip); matched {
		return false, "目标地址命中 ProgramProfile excluded"
	}
	matched, constrained := scopeAddressMatch(profile.Scope, ip)
	if constrained && !matched {
		return false, "目标地址不在 ProgramProfile scope 内"
	}
	return true, ""
}

// scopeAddressMatch reports whether any IP or CIDR entry matches ip and whether
// the list contains an address entry at all. "*" is a host wildcard, not an
// address entry.
func scopeAddressMatch(entries []string, ip net.IP) (matched, constrained bool) {
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" || entry == "*" {
			continue
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			constrained = true
			if network.Contains(ip) {
				matched = true
			}
			continue
		}
		if candidate := net.ParseIP(entry); candidate != nil {
			constrained = true
			if candidate.Equal(ip) {
				matched = true
			}
		}
	}
	return matched, constrained
}

func normalizeScopeHost(host, rawURL string) string {
	host = strings.TrimSpace(host)
	if host == "" && strings.TrimSpace(rawURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
			host = u.Hostname()
		}
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil {
			host = u.Hostname()
		}
	}
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
}

func programScopeMatches(entries []string, host string, plainMatchesSubdomains bool) bool {
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			if hostIP := net.ParseIP(host); hostIP != nil && network.Contains(hostIP) {
				return true
			}
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			if hostIP := net.ParseIP(host); hostIP != nil && hostIP.Equal(ip) {
				return true
			}
			continue
		}
		if strings.Contains(entry, "://") {
			if u, err := url.Parse(entry); err == nil {
				entry = u.Hostname()
			}
		} else if slash := strings.IndexByte(entry, '/'); slash > 0 {
			entry = entry[:slash]
		}
		entry = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), ".")
		switch {
		case strings.HasPrefix(entry, "*."):
			suffix := strings.TrimPrefix(entry, "*.")
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
		case strings.HasPrefix(entry, "."):
			suffix := strings.TrimPrefix(entry, ".")
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
		default:
			if host == entry || (plainMatchesSubdomains && strings.HasSuffix(host, "."+entry)) {
				return true
			}
		}
	}
	return false
}
