package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Intent dependency modes. all requires every ref, any requires one ref, and
// human waits for an explicit operator approval before the intent is claimable.
const (
	IntentDependencyAll   = "all"
	IntentDependencyAny   = "any"
	IntentDependencyHuman = "human"
)

// Intent dependency states reuse the task-level precondition vocabulary plus the
// two scheduling states that only dependencies use.
const (
	IntentDependencySatisfied       = PreconditionSatisfied
	IntentDependencyUnmet           = PreconditionUnmet
	IntentDependencyUnknown         = PreconditionUnknown
	IntentDependencyConflict        = PreconditionConflict
	IntentDependencyExpired         = PreconditionExpired
	IntentDependencyWaitingForHuman = "waiting_for_human"
	IntentDependencyReady           = "ready"
)

const (
	maxIntentDependencyGroups = 32
	maxIntentDependencyRefs   = 32
	maxIntentDependencyRefLen = 512
)

// IntentDependencyGroup is one declared dependency group. Refs is empty only for
// human groups, which wait for approval without naming another condition.
type IntentDependencyGroup struct {
	ID   string   `json:"id"`
	Mode string   `json:"mode"` // all/any/human
	Refs []string `json:"refs"` // refs may be empty for human
}

// IntentDependencyCondition is one ref resolved against the task ledgers.
type IntentDependencyCondition struct {
	Ref    string `json:"ref"`
	Kind   string `json:"kind"`  // goal/capability/credential/channel/foothold/fact/intent/manual
	State  string `json:"state"` // satisfied/unmet/unknown/conflict/expired/waiting_for_human
	Detail string `json:"detail,omitempty"`
}

// IntentDependencyGroupStatus is one group's resolved state and approval record.
type IntentDependencyGroupStatus struct {
	ID         string                      `json:"id"`
	Mode       string                      `json:"mode"`
	State      string                      `json:"state"`
	Reason     string                      `json:"reason,omitempty"`
	Conditions []IntentDependencyCondition `json:"conditions"`
	Approved   bool                        `json:"approved,omitempty"`
	ApprovedBy string                      `json:"approved_by,omitempty"`
	ApprovedAt string                      `json:"approved_at,omitempty"`
}

// IntentDependencyStatus is the whole intent's dependency evaluation.
type IntentDependencyStatus struct {
	State     string                        `json:"state"`
	Reason    string                        `json:"reason,omitempty"`
	CheckedAt string                        `json:"checked_at"`
	Groups    []IntentDependencyGroupStatus `json:"groups"`
}

// IntentDependencyApproval is the stored human approval for one group.
type IntentDependencyApproval struct {
	Actor string `json:"actor"`
	At    string `json:"at"`
	Note  string `json:"note,omitempty"`
}

// NormalizeIntentDependencies validates group ids, modes, ref counts and ref
// syntax. It is the single entry point used by add_intent and by resolution.
func NormalizeIntentDependencies(groups []IntentDependencyGroup) ([]IntentDependencyGroup, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	if len(groups) > maxIntentDependencyGroups {
		return nil, fmt.Errorf("depends_on 最多 %d 组，当前 %d 组", maxIntentDependencyGroups, len(groups))
	}
	out := make([]IntentDependencyGroup, 0, len(groups))
	seen := make(map[string]bool, len(groups))
	totalRefLen := 0
	for _, group := range groups {
		group.ID = strings.TrimSpace(group.ID)
		if group.ID == "" {
			return nil, errors.New("depends_on 每组必须有 id")
		}
		if seen[group.ID] {
			return nil, fmt.Errorf("depends_on 组 id %q 重复", group.ID)
		}
		seen[group.ID] = true
		group.Mode = strings.ToLower(strings.TrimSpace(group.Mode))
		if group.Mode == "" {
			group.Mode = IntentDependencyAll
		}
		switch group.Mode {
		case IntentDependencyAll, IntentDependencyAny, IntentDependencyHuman:
		default:
			return nil, fmt.Errorf("依赖组 %q 的 mode 只能是 all / any / human", group.ID)
		}
		if len(group.Refs) > maxIntentDependencyRefs {
			return nil, fmt.Errorf("依赖组 %q 的 refs 最多 %d 条，当前 %d 条", group.ID, maxIntentDependencyRefs, len(group.Refs))
		}
		refs := make([]string, 0, len(group.Refs))
		for _, ref := range group.Refs {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				continue
			}
			totalRefLen += len(ref)
			if totalRefLen > maxIntentDependencyRefLen {
				return nil, fmt.Errorf("depends_on 的 ref 总长度不能超过 %d 个字符", maxIntentDependencyRefLen)
			}
			if _, _, err := parseIntentDependencyRef(ref); err != nil {
				return nil, fmt.Errorf("依赖组 %q 的引用 %q 无效：%w", group.ID, ref, err)
			}
			refs = append(refs, ref)
		}
		if group.Mode != IntentDependencyHuman && len(refs) == 0 {
			return nil, fmt.Errorf("依赖组 %q 的 mode=%s 至少需要一条 refs", group.ID, group.Mode)
		}
		group.Refs = refs
		out = append(out, group)
	}
	return out, nil
}

// parseIntentDependencyRef splits and validates one dependency ref.
func parseIntentDependencyRef(ref string) (kind, value string, err error) {
	ref = strings.TrimSpace(ref)
	if ref == "manual" {
		return "manual", "", nil
	}
	kind, value, ok := strings.Cut(ref, ":")
	if !ok {
		return "", "", errors.New("需要 <kind>:<value> 形式或 manual")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "", errors.New("引用缺少值")
	}
	switch kind {
	case "goal", "credential", "fact", "intent":
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return "", "", fmt.Errorf("%s 引用需要正整数 id", kind)
		}
	case "capability":
		name, subject, hasSubject := strings.Cut(value, "@")
		if strings.TrimSpace(name) == "" {
			return "", "", errors.New("capability 引用需要能力名称")
		}
		if hasSubject && strings.TrimSpace(subject) == "" {
			return "", "", errors.New("capability 引用的 @ 后需要主体")
		}
	case "channel":
		if strings.TrimSpace(value) == "" {
			return "", "", errors.New("channel 引用需要通道名称")
		}
	case "foothold":
		if strings.TrimSpace(value) == "" {
			return "", "", errors.New("foothold 引用需要 id 或名称")
		}
	default:
		return "", "", fmt.Errorf("不支持的引用类型 %q", kind)
	}
	return kind, value, nil
}

// ResolveIntentDependencies evaluates the payload's depends_on groups against
// the task ledgers. The returned State is "ready" only when every group is
// satisfied; otherwise it carries the most severe group state.
func ResolveIntentDependencies(d *DB, taskID int64, payload json.RawMessage, now time.Time) (IntentDependencyStatus, error) {
	status := IntentDependencyStatus{
		State:     IntentDependencyReady,
		CheckedAt: now.UTC().Format(time.RFC3339),
		Groups:    []IntentDependencyGroupStatus{},
	}
	if d == nil {
		return status, errors.New("database unavailable")
	}
	if now.IsZero() {
		now = time.Now()
		status.CheckedAt = now.UTC().Format(time.RFC3339)
	}
	var raw struct {
		DependsOn []IntentDependencyGroup             `json:"depends_on"`
		Approvals map[string]IntentDependencyApproval `json:"dependency_approvals"`
	}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &raw); err != nil {
			return status, fmt.Errorf("读取意图依赖失败：%w", err)
		}
	}
	groups, err := NormalizeIntentDependencies(raw.DependsOn)
	if err != nil {
		return status, err
	}
	if len(groups) == 0 {
		return status, nil
	}
	if taskID <= 0 {
		return status, errors.New("意图依赖解析需要任务 id")
	}
	task, err := d.GetTask(taskID)
	if err != nil {
		return status, err
	}
	if task == nil {
		return status, fmt.Errorf("任务 %d 不存在", taskID)
	}
	resolver := intentDependencyResolver{
		d:         d,
		taskID:    taskID,
		store:     d.Exploration(task.ExplorationID),
		now:       now,
		approvals: raw.Approvals,
	}
	for _, group := range groups {
		status.Groups = append(status.Groups, resolver.resolveGroup(group))
	}
	status.State, status.Reason = intentDependencyOverall(status.Groups)
	return status, nil
}

// UpdateIntentPayloadFields merges fields into one local intent payload. Only
// intents of this exploration are writable. Dependency state, wait deadlines and
// approvals live here so the intent's own state stays open.
func (s *ExplorationStore) UpdateIntentPayloadFields(intentID int64, fields map[string]any) error {
	if s == nil || s.db == nil {
		return errors.New("database unavailable")
	}
	if intentID <= 0 {
		return errors.New("更新意图 payload 需要意图 id")
	}
	if len(fields) == 0 {
		return nil
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	raw = jsonbClean(raw)
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET payload = payload || $1::jsonb, content_version = content_version + 1
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, string(raw), intentID, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("意图 %d 不存在于本任务", intentID)
	}
	return nil
}

// ResolveIntentDependencies evaluates a payload against this store's database
// and the given task. It keeps tool code independent of the private DB handle.
func (s *ExplorationStore) ResolveIntentDependencies(taskID int64, payload json.RawMessage, now time.Time) (IntentDependencyStatus, error) {
	if s == nil || s.db == nil {
		return IntentDependencyStatus{}, errors.New("database unavailable")
	}
	return ResolveIntentDependencies(s.db, taskID, payload, now)
}

type intentDependencyResolver struct {
	d         *DB
	taskID    int64
	store     *ExplorationStore
	now       time.Time
	approvals map[string]IntentDependencyApproval
}

func (r *intentDependencyResolver) resolveGroup(group IntentDependencyGroup) IntentDependencyGroupStatus {
	result := IntentDependencyGroupStatus{
		ID:         group.ID,
		Mode:       group.Mode,
		Conditions: make([]IntentDependencyCondition, 0, len(group.Refs)),
	}
	approval, approved := r.approvals[group.ID]
	if approved {
		result.Approved = true
		result.ApprovedBy = strings.TrimSpace(approval.Actor)
		result.ApprovedAt = strings.TrimSpace(approval.At)
	}
	for _, ref := range group.Refs {
		condition, err := r.resolveRef(ref, approved)
		if err != nil {
			condition = IntentDependencyCondition{
				Ref: ref, Kind: intentDependencyRefKind(ref),
				State: IntentDependencyUnknown, Detail: err.Error(),
			}
		}
		result.Conditions = append(result.Conditions, condition)
	}
	if group.Mode == IntentDependencyHuman {
		if approved {
			result.State = IntentDependencySatisfied
			return result
		}
		result.State = IntentDependencyWaitingForHuman
		result.Reason = fmt.Sprintf("依赖组 %s 需要人工确认", group.ID)
		if note := strings.TrimSpace(approval.Note); note != "" {
			result.Reason += "：" + note
		}
		return result
	}
	result.State = intentDependencyGroupState(group.Mode, result.Conditions)
	if result.State != IntentDependencySatisfied {
		result.Reason = intentDependencyGroupReason(group.ID, result.State, result.Conditions)
	}
	return result
}

func (r *intentDependencyResolver) resolveRef(ref string, approved bool) (IntentDependencyCondition, error) {
	kind, value, err := parseIntentDependencyRef(ref)
	if err != nil {
		return IntentDependencyCondition{}, err
	}
	switch kind {
	case "manual":
		if approved {
			return IntentDependencyCondition{Ref: ref, Kind: kind, State: IntentDependencySatisfied}, nil
		}
		return IntentDependencyCondition{Ref: ref, Kind: kind, State: IntentDependencyWaitingForHuman, Detail: "等待人工确认"}, nil
	case "goal":
		return r.resolveGoal(ref, value)
	case "capability":
		return r.resolveCapability(ref, value)
	case "credential":
		return r.resolveCredential(ref, value)
	case "channel":
		return r.resolveChannel(ref, value)
	case "foothold":
		return r.resolveFoothold(ref, value)
	case "fact", "intent":
		return r.resolveNodeRef(ref, kind, value)
	default:
		return IntentDependencyCondition{Ref: ref, Kind: kind, State: IntentDependencyUnknown}, nil
	}
}

func (r *intentDependencyResolver) resolveGoal(ref, value string) (IntentDependencyCondition, error) {
	out := IntentDependencyCondition{Ref: ref, Kind: "goal"}
	id, _ := strconv.ParseInt(value, 10, 64)
	node, err := r.store.GetNode(id)
	if err != nil {
		return out, err
	}
	if node == nil || node.Kind != KindGoal {
		out.State = IntentDependencyUnknown
		out.Detail = "本任务没有该目标"
		return out, nil
	}
	switch node.State {
	case "met":
		out.State = IntentDependencySatisfied
	case "open":
		out.State = IntentDependencyUnmet
		out.Detail = "目标仍为 open"
	default:
		out.State = IntentDependencyExpired
		out.Detail = "目标状态为 " + node.State
	}
	return out, nil
}

func (r *intentDependencyResolver) resolveCapability(ref, value string) (IntentDependencyCondition, error) {
	out := IntentDependencyCondition{Ref: ref, Kind: "capability"}
	name, subject, _ := strings.Cut(value, "@")
	view, err := r.d.CapabilityPath(r.taskID, strings.TrimSpace(subject), strings.TrimSpace(name), 100, false)
	if err != nil {
		return out, err
	}
	conflict, ready, pending, closed, transportClosed, unknown := false, false, false, false, false, false
	detail := ""
	for _, entry := range append(append([]CapabilityPathEntry{}, view.Held...), view.Required...) {
		switch entry.Readiness {
		case CapabilityReadinessReady:
			ready = true
		case CapabilityReadinessBlocked:
			conflict = true
			if detail == "" {
				detail = entry.ReadinessReason
			}
		case CapabilityReadinessTransportClosed:
			transportClosed = true
			if detail == "" {
				detail = entry.ReadinessReason
			}
		case CapabilityReadinessPending:
			pending = true
		default:
			unknown = true
		}
	}
	if len(view.Required) > 0 {
		pending = true
	}
	if len(view.Closed) > 0 {
		closed = true
	}
	if len(view.Held) == 0 && len(view.Required) == 0 && len(view.Closed) == 0 {
		out.State = IntentDependencyUnknown
		out.Detail = "能力账本没有匹配条目"
		return out, nil
	}
	if view.Truncated {
		out.State = IntentDependencyUnknown
		out.Detail = "能力账本查询结果被截断，无法确认是否还有未返回的阻塞条目"
		return out, nil
	}
	switch {
	case ready:
		out.State = IntentDependencySatisfied
	case conflict:
		out.State = IntentDependencyUnmet
		out.Detail = detail
		if out.Detail == "" {
			out.Detail = "匹配能力被阻塞，不能视为冲突或已撤销"
		}
	case transportClosed:
		out.State = IntentDependencyUnmet
		out.Detail = "本地传输已关闭；目标侧能力状态未撤销，需要重建入口"
		if detail != "" {
			out.Detail = detail + "；" + out.Detail
		}
	case closed:
		out.State = IntentDependencyExpired
		out.Detail = "匹配能力已关闭"
	case pending:
		out.State = IntentDependencyUnmet
		out.Detail = "匹配能力仍处于待取得状态"
	case unknown:
		out.State = IntentDependencyUnknown
		out.Detail = "匹配能力的就绪状态无法确认"
	}
	return out, nil
}

func (r *intentDependencyResolver) resolveCredential(ref, value string) (IntentDependencyCondition, error) {
	out := IntentDependencyCondition{Ref: ref, Kind: "credential"}
	id, _ := strconv.ParseInt(value, 10, 64)
	credential, err := r.d.GetTaskCredential(r.taskID, id)
	if err != nil {
		return out, err
	}
	if credential == nil {
		out.State = IntentDependencyExpired
		out.Detail = "凭据不存在或已删除"
		return out, nil
	}
	if credential.CooldownUntil != nil && r.now.Before(*credential.CooldownUntil) {
		out.State = IntentDependencyUnmet
		out.Detail = "凭据仍在冷却期，冷却结束并重新认证前不可复用"
		return out, nil
	}
	switch credential.Health {
	case "locked":
		out.State = IntentDependencyConflict
		out.Detail = "凭据已锁定"
	case "failed":
		out.State = IntentDependencyExpired
		out.Detail = "凭据健康状态为 failed，重新认证前不可复用"
	case "ok":
		out.State = IntentDependencySatisfied
	default:
		out.State = IntentDependencyUnknown
		out.Detail = "凭据健康状态为 " + credential.Health + "，无法确认可用性"
	}
	return out, nil
}

func (r *intentDependencyResolver) resolveChannel(ref, value string) (IntentDependencyCondition, error) {
	out := IntentDependencyCondition{Ref: ref, Kind: "channel"}
	channels, err := r.d.ListTaskChannels(r.taskID, 500)
	if err != nil {
		return out, err
	}
	exists, conflict, expired, satisfied := false, false, false, false
	for _, channel := range channels {
		if channel.Name != value {
			continue
		}
		exists = true
		switch channel.State {
		case "active", "verified":
			satisfied = true
		case "expired", "closed", "cleaned":
			expired = true
		case "degraded":
			conflict = true
		}
	}
	switch {
	case !exists:
		out.State = IntentDependencyUnknown
		out.Detail = "本任务没有该通道"
	case conflict:
		out.State = IntentDependencyConflict
		out.Detail = "通道处于 degraded"
	case expired:
		out.State = IntentDependencyExpired
		out.Detail = "通道已失效或清理"
	case satisfied:
		out.State = IntentDependencySatisfied
	default:
		out.State = IntentDependencyUnknown
		out.Detail = "通道状态无法确认"
	}
	return out, nil
}

func (r *intentDependencyResolver) resolveFoothold(ref, value string) (IntentDependencyCondition, error) {
	out := IntentDependencyCondition{Ref: ref, Kind: "foothold"}
	footholds, err := r.d.ListTaskFootholds(r.taskID)
	if err != nil {
		return out, err
	}
	exists, conflict, expired, satisfied := false, false, false, false
	for _, foothold := range footholds {
		if strconv.FormatInt(foothold.ID, 10) != value && foothold.PivotName != value {
			continue
		}
		exists = true
		switch foothold.State {
		case "active":
			satisfied = true
		case "lost", "expired":
			expired = true
		case "degraded":
			conflict = true
		}
	}
	switch {
	case !exists:
		out.State = IntentDependencyUnknown
		out.Detail = "本任务没有该立足点"
	case conflict:
		out.State = IntentDependencyConflict
		out.Detail = "立足点处于 degraded"
	case expired:
		out.State = IntentDependencyExpired
		out.Detail = "立足点已丢失或过期"
	case satisfied:
		out.State = IntentDependencySatisfied
	default:
		out.State = IntentDependencyUnknown
		out.Detail = "立足点状态无法确认"
	}
	return out, nil
}

func (r *intentDependencyResolver) resolveNodeRef(ref, kind, value string) (IntentDependencyCondition, error) {
	out := IntentDependencyCondition{Ref: ref, Kind: kind}
	id, _ := strconv.ParseInt(value, 10, 64)
	node, err := r.store.GetNodeWithSources(id)
	if err != nil {
		return out, err
	}
	if node == nil || node.Inherited || node.Kind != kind {
		out.State = IntentDependencyUnknown
		out.Detail = "本任务没有该节点"
		return out, nil
	}
	if kind == "fact" {
		if state, _, _ := ReviewState(node); state == ObservationReviewNeedsReview {
			out.State = IntentDependencyExpired
			out.Detail = "事实已被标记 needs_review"
			return out, nil
		}
		if node.State == StateIntentDeleted {
			out.State = IntentDependencyExpired
			out.Detail = "事实已删除"
			return out, nil
		}
		out.State = IntentDependencySatisfied
		return out, nil
	}
	switch node.State {
	case StateIntentDeleted:
		out.State = IntentDependencyExpired
		out.Detail = "意图已删除"
	case "done":
		out.State = IntentDependencySatisfied
	case "open", "running", "paused":
		out.State = IntentDependencyUnmet
		out.Detail = "意图仍为 " + node.State
	case "exhausted", "stopped":
		out.State = IntentDependencyExpired
		out.Detail = "意图已进入终态 " + node.State + "，不可恢复"
	case "blocked":
		out.State = IntentDependencyConflict
		out.Detail = "意图状态为 " + node.State
	default:
		out.State = IntentDependencyUnknown
		out.Detail = "意图状态为 " + node.State
	}
	return out, nil
}

func intentDependencyRefKind(ref string) string {
	kind, _, err := parseIntentDependencyRef(ref)
	if err != nil {
		return "unknown"
	}
	return kind
}

func intentDependencyGroupState(mode string, conditions []IntentDependencyCondition) string {
	if len(conditions) == 0 {
		return IntentDependencyUnknown
	}
	switch mode {
	case IntentDependencyAny:
		allUnknown := true
		for _, condition := range conditions {
			if condition.State == IntentDependencySatisfied {
				return IntentDependencySatisfied
			}
			if condition.State != IntentDependencyUnknown {
				allUnknown = false
			}
		}
		if allUnknown {
			return IntentDependencyUnknown
		}
	}
	state := IntentDependencySatisfied
	severity := 0
	for _, condition := range conditions {
		current := intentDependencySeverity(condition.State)
		if current > severity {
			severity = current
			state = condition.State
		}
	}
	return state
}

func intentDependencyGroupReason(groupID, state string, conditions []IntentDependencyCondition) string {
	severity := intentDependencySeverity(state)
	for _, condition := range conditions {
		if intentDependencySeverity(condition.State) != severity {
			continue
		}
		if condition.Detail != "" {
			return fmt.Sprintf("依赖组 %s（%s）：%s %s", groupID, state, condition.Ref, condition.Detail)
		}
		return fmt.Sprintf("依赖组 %s（%s）：%s 未满足", groupID, state, condition.Ref)
	}
	return fmt.Sprintf("依赖组 %s 状态为 %s", groupID, state)
}

func intentDependencyOverall(groups []IntentDependencyGroupStatus) (string, string) {
	if len(groups) == 0 {
		return IntentDependencyReady, ""
	}
	state := IntentDependencySatisfied
	reason := ""
	severity := 0
	for _, group := range groups {
		if reason == "" && group.State != IntentDependencySatisfied {
			reason = group.Reason
		}
		current := intentDependencySeverity(group.State)
		if current > severity {
			severity = current
			state = group.State
		}
	}
	if severity == 0 {
		return IntentDependencyReady, ""
	}
	return state, reason
}

func intentDependencySeverity(state string) int {
	switch state {
	case IntentDependencyConflict:
		return 5
	case IntentDependencyExpired:
		return 4
	case IntentDependencyWaitingForHuman:
		return 3
	case IntentDependencyUnmet:
		return 2
	case IntentDependencyUnknown:
		return 1
	case IntentDependencySatisfied:
		return 0
	default:
		return 0
	}
}
