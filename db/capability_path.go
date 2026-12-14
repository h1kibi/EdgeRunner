package db

import (
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Capability readiness values. readiness answers "can this capability be used
// now", not "does the target-side capability exist": a closed local transport
// keeps a held capability held.
const (
	CapabilityReadinessReady           = "ready"
	CapabilityReadinessBlocked         = "blocked"
	CapabilityReadinessUnknown         = "unknown"
	CapabilityReadinessTransportClosed = "transport_closed"
	CapabilityReadinessPending         = "pending"
	CapabilityReadinessInactive        = "inactive"
)

// Transport states describe the local session that carried a capability.
const (
	CapabilityTransportAvailable = "available"
	CapabilityTransportDirect    = "direct"
	CapabilityTransportClosed    = "closed"
	CapabilityTransportDegraded  = "degraded"
	CapabilityTransportUnknown   = "unknown"
)

// Precondition states follow the task-level dependency vocabulary.
const (
	PreconditionSatisfied       = "satisfied"
	PreconditionUnmet           = "unmet"
	PreconditionUnknown         = "unknown"
	PreconditionConflict        = "conflict"
	PreconditionExpired         = "expired"
	PreconditionCoolingDown     = "cooling_down"
	PreconditionTransportClosed = "transport_closed"
)

// CapabilityTransport is the observed state of the session recorded on a
// capability row. It never asserts that the target-side capability was revoked.
type CapabilityTransport struct {
	Channel        string     `json:"channel"`
	State          string     `json:"state"`
	Reason         string     `json:"reason"`
	Recovery       string     `json:"recovery,omitempty"`
	NeedsHuman     bool       `json:"needs_human,omitempty"`
	ChannelID      int64      `json:"channel_id,omitempty"`
	ChannelState   string     `json:"channel_state,omitempty"`
	FootholdID     int64      `json:"foothold_id,omitempty"`
	FootholdState  string     `json:"foothold_state,omitempty"`
	LastVerifiedAt *time.Time `json:"last_verified_at,omitempty"`
}

// CapabilityPrecondition is one required ref resolved against the ledgers.
type CapabilityPrecondition struct {
	Ref    string `json:"ref"`
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// cycle records that this ref reached a capability already being resolved.
	// It stays internal and never serializes.
	cycle bool
}

// CapabilityPathEntry is one capability with its readiness and evidence.
type CapabilityPathEntry struct {
	CapabilityEntry
	Freshness       string                   `json:"freshness"`
	AgeSeconds      int64                    `json:"age_seconds,omitempty"`
	Readiness       string                   `json:"readiness"`
	ReadinessReason string                   `json:"readiness_reason,omitempty"`
	Transport       CapabilityTransport      `json:"transport"`
	Preconditions   []CapabilityPrecondition `json:"preconditions"`
}

// CapabilityPathView is the on-demand answer for planner and worker queries.
type CapabilityPathView struct {
	TaskID        int64                 `json:"task_id"`
	Subject       string                `json:"subject,omitempty"`
	Capability    string                `json:"capability,omitempty"`
	Counts        map[string]int        `json:"counts"`
	Total         int                   `json:"total"`
	MatchedTotal  int                   `json:"matched_total"`
	Held          []CapabilityPathEntry `json:"held"`
	Required      []CapabilityPathEntry `json:"required"`
	Closed        []CapabilityPathEntry `json:"closed"`
	Candidates    []AttackPathEdge      `json:"candidates"`
	CandidateNote string                `json:"candidate_note"`
	Truncated     bool                  `json:"truncated"`
	Returned      map[string]int        `json:"returned"`
	Query         string                `json:"query"`
}

// capabilityEvaluation is one capability row resolved against its transport,
// its preconditions and the current entry instance.
type capabilityEvaluation struct {
	readiness     string
	reason        string
	transport     CapabilityTransport
	preconditions []CapabilityPrecondition
	// cycle marks an evaluation reached through a circular dependency so the
	// caller can keep it unknown instead of reading "required" as unmet.
	cycle bool
	// causes are the stable blocking details behind a definitive verdict. They
	// never embed another in-cycle row's evolving reason, so a reference inside
	// a cycle can carry the real blocker (a locked credential, a closed channel)
	// without the two rows appending each other's text on every pass.
	causes []string
}

// capabilityPivotSession is the local session state for one pivot name,
// classified from the channel and foothold ledgers together.
type capabilityPivotSession struct {
	state          string
	expired        bool
	reason         string
	recovery       string
	needsHuman     bool
	channelID      int64
	channelState   string
	footholdID     int64
	footholdState  string
	lastVerifiedAt *time.Time
}

type capabilityPathResolver struct {
	entries      map[string][]CapabilityEntry // key capability + "\x00" + subject; zones and channels stay separate
	byCapability map[string][]CapabilityEntry // key capability; name-only refs resolve across subjects
	entriesByID  map[int64]CapabilityEntry
	channels     map[string]TaskChannel
	footholds    map[string]TaskFoothold
	footholdIDs  map[string]TaskFoothold
	credentials  map[int64]TaskCredential
	evaluations  map[int64]capabilityEvaluation
	dependencies map[int64][]int64 // capability row -> candidate rows its refs resolve to
	// activeCycle holds the rows of the dependency component currently being
	// resolved. Refs into it are provisional until that component settles, so a
	// cycle cannot read as satisfied through a partially computed row.
	activeCycle map[int64]bool
	now         time.Time
}

func capabilityPathKey(capability, subject string) string {
	return strings.ToLower(strings.TrimSpace(capability)) + "\x00" + strings.ToLower(strings.TrimSpace(subject))
}

// capabilityPathChannelNames lists the pivot names referenced by capability rows
// or their preconditions so the resolver can query exactly those channels.
func capabilityPathChannelNames(entries []CapabilityEntry) []string {
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, len(entries))
	add := func(name string) {
		name = strings.TrimSpace(name)
		key := strings.ToLower(name)
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, name)
	}
	for _, entry := range entries {
		channel := strings.ToLower(strings.TrimSpace(entry.Channel))
		if strings.HasPrefix(channel, CapabilityChannelPrefix) {
			add(strings.TrimPrefix(channel, CapabilityChannelPrefix))
		}
		for _, ref := range entry.Preconditions {
			kind, value, ok := strings.Cut(strings.TrimSpace(ref), ":")
			if ok && strings.EqualFold(strings.TrimSpace(kind), "channel") {
				add(value)
			}
		}
	}
	return out
}

// capabilityChannelExpired follows the channel lifecycle: an explicit expired
// state or a passed expires_at ends the local session; closed/cleaned do not
// count as expired because they already have their own state.
func capabilityChannelExpired(channel TaskChannel, now time.Time) bool {
	if channel.State == "expired" {
		return true
	}
	if channel.State == "closed" || channel.State == "cleaned" {
		return false
	}
	return channel.ExpiresAt != nil && !now.Before(*channel.ExpiresAt)
}

func capabilityMatchesFilter(entry CapabilityEntry, subject, capability string) bool {
	subject = strings.TrimSpace(subject)
	capability = strings.TrimSpace(capability)
	if capability != "" && !strings.EqualFold(entry.Capability, capability) {
		return false
	}
	if subject != "" && !strings.EqualFold(entry.Subject, subject) {
		return false
	}
	return true
}

// CapabilityPath resolves held, required and closed capabilities with transport
// state, precondition readiness and inferred candidate relations. subject and
// capability are exact filters; empty means every row. limit bounds each list.
func (d *DB) CapabilityPath(taskID int64, subject, capability string, limit int, includeCandidates bool) (*CapabilityPathView, error) {
	if d == nil {
		return nil, errors.New("database unavailable")
	}
	if taskID <= 0 {
		return nil, errors.New("capability path requires a task id")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	view := &CapabilityPathView{
		TaskID: taskID, Subject: strings.TrimSpace(subject), Capability: strings.TrimSpace(capability),
		Counts: map[string]int{CapabilityHeld: 0, CapabilityRequired: 0, CapabilityClosed: 0},
		Held:   []CapabilityPathEntry{}, Required: []CapabilityPathEntry{}, Closed: []CapabilityPathEntry{},
		Candidates:    []AttackPathEdge{},
		CandidateNote: "候选关系来自名称或地址匹配，未经实际执行验证，不能当作可执行路径",
		Returned:      map[string]int{},
		Query:         "capability_path",
	}

	entries, err := d.queryCapabilityEntries(taskID, `1=1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	footholds, err := d.ListTaskFootholds(taskID)
	if err != nil {
		return nil, err
	}
	// Only the channels named by a capability or one of its condition refs are
	// resolved. Reading the newest N rows would misreport an older live channel
	// as missing once a long task accumulates more channels than the window.
	channels, err := d.ListTaskChannelsByNames(taskID, "pivot", capabilityPathChannelNames(entries))
	if err != nil {
		return nil, err
	}
	credentials, err := d.ListTaskCredentials(taskID)
	if err != nil {
		return nil, err
	}

	resolver := &capabilityPathResolver{
		entries:      make(map[string][]CapabilityEntry, len(entries)),
		byCapability: make(map[string][]CapabilityEntry, len(entries)),
		entriesByID:  make(map[int64]CapabilityEntry, len(entries)),
		channels:     make(map[string]TaskChannel, len(channels)),
		footholds:    make(map[string]TaskFoothold, len(footholds)),
		footholdIDs:  make(map[string]TaskFoothold, len(footholds)),
		credentials:  make(map[int64]TaskCredential, len(credentials)),
		evaluations:  make(map[int64]capabilityEvaluation, len(entries)),
		now:          time.Now(),
	}
	for _, entry := range entries {
		view.Total++
		view.Counts[entry.Status]++
		key := capabilityPathKey(entry.Capability, entry.Subject)
		resolver.entries[key] = append(resolver.entries[key], entry)
		capability := strings.ToLower(strings.TrimSpace(entry.Capability))
		resolver.byCapability[capability] = append(resolver.byCapability[capability], entry)
		resolver.entriesByID[entry.ID] = entry
	}
	for _, channel := range channels {
		key := strings.ToLower(strings.TrimSpace(channel.Kind)) + "/" + strings.ToLower(strings.TrimSpace(channel.Name))
		if _, exists := resolver.channels[key]; !exists {
			resolver.channels[key] = channel
		}
	}
	for _, foothold := range footholds {
		// ListTaskFootholds orders by id, so keep the newest instance for a name;
		// a superseded old row must not describe the current transport.
		key := strings.ToLower(strings.TrimSpace(foothold.PivotName))
		if existing, exists := resolver.footholds[key]; !exists || foothold.ID > existing.ID {
			resolver.footholds[key] = foothold
		}
		resolver.footholdIDs[strconv.FormatInt(foothold.ID, 10)] = foothold
	}
	for _, credential := range credentials {
		resolver.credentials[credential.ID] = credential
	}
	// Resolve every reachable precondition once, dependencies first, so a later
	// query cannot change the answer and a forked dependency graph is not
	// re-evaluated along each path.
	resolver.resolveAll()

	held, required, closed := 0, 0, 0
	for _, entry := range entries {
		if !capabilityMatchesFilter(entry, view.Subject, view.Capability) {
			continue
		}
		view.MatchedTotal++
		item := resolver.pathEntry(entry)
		switch entry.Status {
		case CapabilityHeld:
			if held < limit {
				view.Held = append(view.Held, item)
			} else {
				view.Truncated = true
			}
			held++
		case CapabilityRequired:
			if required < limit {
				view.Required = append(view.Required, item)
			} else {
				view.Truncated = true
			}
			required++
		case CapabilityClosed:
			if closed < limit {
				view.Closed = append(view.Closed, item)
			} else {
				view.Truncated = true
			}
			closed++
		}
	}
	view.Returned = map[string]int{"held": len(view.Held), "required": len(view.Required), "closed": len(view.Closed)}

	if includeCandidates {
		graph, err := d.AttackPath(taskID)
		if err != nil {
			return nil, err
		}
		candidates, truncated := filterInferredCandidates(graph, view.Subject, view.Capability, limit)
		view.Candidates = candidates
		view.Returned["candidates"] = len(candidates)
		if truncated {
			view.Truncated = true
		}
	}
	return view, nil
}

func (r *capabilityPathResolver) pathEntry(entry CapabilityEntry) CapabilityPathEntry {
	item := CapabilityPathEntry{CapabilityEntry: entry, Freshness: "unverified"}
	if entry.LastVerifiedAt != nil {
		item.Freshness = "verified"
		age := int64(r.now.Sub(*entry.LastVerifiedAt).Seconds())
		if age < 0 {
			age = 0
		}
		item.AgeSeconds = age
	}
	evaluation := r.evaluate(entry)
	item.Transport = evaluation.transport
	item.Preconditions = evaluation.preconditions
	item.Readiness = evaluation.readiness
	item.ReadinessReason = evaluation.reason
	return item
}

// capabilityCycleReason is the stable message for a reference that cannot be
// decided inside its own dependency cycle. It is used while the referenced row
// is still unknown; a definitive row instead propagates its settled causes.
func capabilityCycleReason(entry CapabilityEntry) string {
	return "循环依赖：能力 " + entry.Capability + "@" + entry.Subject + " 的条件最终引用自身，无法判定"
}

// capabilityCycleEvaluation is the provisional readiness of a row whose own
// dependency cycle has not settled. It stays unknown: a circular reference must
// never read as satisfied or as a definite closure.
func capabilityCycleEvaluation(entry CapabilityEntry) capabilityEvaluation {
	return capabilityEvaluation{
		readiness: CapabilityReadinessUnknown,
		reason:    capabilityCycleReason(entry),
		transport: CapabilityTransport{
			Channel: strings.ToLower(strings.TrimSpace(entry.Channel)),
			State:   CapabilityTransportUnknown,
			Reason:  "能力条件存在循环依赖，当前可达性无法确认",
		},
		preconditions: []CapabilityPrecondition{},
		cycle:         true,
	}
}

// capabilityPropagationDetail describes a reference target that is still inside
// its dependency cycle. A definitive verdict carries its settled blocking causes
// so a credential failure on one side reaches the other side and its downstream;
// only a genuinely unresolved target falls back to the stable cycle message.
func capabilityPropagationDetail(candidate CapabilityEntry, evaluation capabilityEvaluation) string {
	prefix := "循环依赖中能力 " + candidate.Capability + "@" + candidate.Subject + " 受阻："
	switch evaluation.readiness {
	case CapabilityReadinessBlocked:
		if detail := strings.Join(evaluation.causes, "；"); detail != "" {
			return prefix + detail
		}
	case CapabilityReadinessTransportClosed, CapabilityReadinessInactive:
		if reason := strings.TrimSpace(evaluation.reason); reason != "" {
			return prefix + reason
		}
	}
	return capabilityCycleReason(candidate)
}

// blockingCauses collects the settled details behind a blocking precondition.
// A reference to a row in the component being resolved contributes that row's
// cause set, never its evolving reason; the set is deduplicated and sorted, so
// two rows cannot append each other's text on every pass and the fixpoint stays
// bounded. References to already-final components keep their final detail.
func (r *capabilityPathResolver) blockingCauses(entry CapabilityEntry, preconditions []CapabilityPrecondition) []string {
	seen := make(map[string]bool, len(preconditions))
	causes := make([]string, 0, len(preconditions))
	add := func(detail string) {
		detail = strings.TrimSpace(detail)
		if detail == "" || seen[detail] {
			return
		}
		seen[detail] = true
		causes = append(causes, detail)
	}
	for index, precondition := range preconditions {
		switch precondition.State {
		case PreconditionUnmet, PreconditionExpired, PreconditionCoolingDown, PreconditionTransportClosed:
		default:
			continue
		}
		if precondition.Kind != "capability" {
			add(precondition.Detail)
			continue
		}
		for _, candidate := range r.capabilityCandidates(entry.Preconditions[index]) {
			evaluation := r.evaluate(candidate)
			if !r.activeCycle[candidate.ID] {
				// The component is final, so the detail is stable.
				add(evaluation.reason)
				continue
			}
			switch evaluation.readiness {
			case CapabilityReadinessBlocked:
				for _, cause := range evaluation.causes {
					add(cause)
				}
			case CapabilityReadinessTransportClosed, CapabilityReadinessInactive:
				add(evaluation.reason)
			}
		}
	}
	sort.Strings(causes)
	return causes
}

// capabilityCycleBudget bounds the work spent settling one cyclic component.
// Readiness only improves from unknown to definitive, but a definitive cause
// set can grow one dependent at a time along a cycle, so a component of n rows
// may need up to n passes. The budget stays a hard bound so a pathological
// component stops early. Rows already definitive at that point keep their
// verdict; only still-unknown rows fall back to the cycle message.
func capabilityCycleBudget(rows int) int {
	return rows*rows + rows*4 + 8
}

func capabilityEvaluationChanged(previous, next capabilityEvaluation) bool {
	if previous.readiness != next.readiness || previous.reason != next.reason || previous.cycle != next.cycle ||
		previous.transport.State != next.transport.State || previous.transport.Reason != next.transport.Reason ||
		len(previous.preconditions) != len(next.preconditions) ||
		!slices.Equal(previous.causes, next.causes) {
		return true
	}
	for i := range previous.preconditions {
		if previous.preconditions[i].State != next.preconditions[i].State ||
			previous.preconditions[i].Detail != next.preconditions[i].Detail {
			return true
		}
	}
	return false
}

// evaluate returns the resolved evaluation of one row. resolveAll stores every
// row before any entry is read, so a missing row means the row was not part of
// this task's ledger read; it reports unknown instead of inventing readiness.
func (r *capabilityPathResolver) evaluate(entry CapabilityEntry) capabilityEvaluation {
	if cached, ok := r.evaluations[entry.ID]; ok {
		return cached
	}
	return capabilityEvaluation{
		readiness: CapabilityReadinessUnknown,
		reason:    "能力行未参与本次账本解析，无法判定",
		transport: CapabilityTransport{
			Channel: strings.ToLower(strings.TrimSpace(entry.Channel)),
			State:   CapabilityTransportUnknown,
			Reason:  "能力行未参与本次账本解析",
		},
		preconditions: []CapabilityPrecondition{},
	}
}

// evaluateRow resolves one row against its transport, entry instance and the
// candidates' current evaluations. All candidate rows of acyclic components are
// already final; candidates still in activeCycle read as provisional.
func (r *capabilityPathResolver) evaluateRow(entry CapabilityEntry) capabilityEvaluation {
	out := capabilityEvaluation{
		transport:     r.transport(entry),
		preconditions: make([]CapabilityPrecondition, 0, len(entry.Preconditions)),
	}
	for _, ref := range entry.Preconditions {
		precondition := r.precondition(ref)
		if precondition.cycle {
			out.cycle = true
		}
		out.preconditions = append(out.preconditions, precondition)
	}
	if readiness, reason, ok := capabilityInvalidationReadiness(entry); ok {
		out.readiness = readiness
		out.reason = reason
		out.causes = []string{reason}
		return out
	}
	if entry.Status == CapabilityClosed {
		// The verdict is inactive regardless of the explanation text. Reason is
		// carried through only as the operator's note.
		out.readiness = CapabilityReadinessInactive
		out.reason = "能力已关闭"
		if note := strings.TrimSpace(entry.Reason); note != "" {
			out.reason += "：" + note
		}
		return out
	}
	out.readiness, out.reason = capabilityReadiness(entry, out.transport, out.preconditions)
	out.causes = r.blockingCauses(entry, out.preconditions)
	return out
}

// resolveAll builds the capability dependency graph and resolves every row in
// dependency order. Each row is evaluated a bounded number of times regardless
// of how many distinct paths reach it.
func (r *capabilityPathResolver) resolveAll() {
	r.dependencies = make(map[int64][]int64, len(r.entriesByID))
	for id, entry := range r.entriesByID {
		seen := make(map[int64]bool, len(entry.Preconditions))
		deps := make([]int64, 0, len(entry.Preconditions))
		for _, ref := range entry.Preconditions {
			for _, candidate := range r.capabilityCandidates(ref) {
				if seen[candidate.ID] {
					continue
				}
				seen[candidate.ID] = true
				deps = append(deps, candidate.ID)
			}
		}
		r.dependencies[id] = deps
	}
	for _, component := range r.stronglyConnectedComponents() {
		r.resolveComponent(component)
	}
}

// stronglyConnectedComponents orders component IDs so that every component a
// row depends on is returned before that row's own component.
func (r *capabilityPathResolver) stronglyConnectedComponents() [][]int64 {
	ids := make([]int64, 0, len(r.entriesByID))
	for id := range r.entriesByID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	index := 0
	indices := make(map[int64]int, len(ids))
	lowlink := make(map[int64]int, len(ids))
	onStack := make(map[int64]bool, len(ids))
	stack := make([]int64, 0, len(ids))
	components := make([][]int64, 0, len(ids))

	var visit func(id int64)
	visit = func(id int64) {
		indices[id] = index
		lowlink[id] = index
		index++
		stack = append(stack, id)
		onStack[id] = true
		for _, dep := range r.dependencies[id] {
			if _, seen := indices[dep]; !seen {
				visit(dep)
				if lowlink[dep] < lowlink[id] {
					lowlink[id] = lowlink[dep]
				}
				continue
			}
			if onStack[dep] && indices[dep] < lowlink[id] {
				lowlink[id] = indices[dep]
			}
		}
		if lowlink[id] != indices[id] {
			return
		}
		component := make([]int64, 0, 1)
		for {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			onStack[top] = false
			component = append(component, top)
			if top == id {
				break
			}
		}
		if len(component) > 1 {
			sort.Slice(component, func(i, j int) bool { return component[i] < component[j] })
		}
		components = append(components, component)
	}
	for _, id := range ids {
		if _, seen := indices[id]; !seen {
			visit(id)
		}
	}
	return components
}

// resolveComponent finalizes one dependency component. A single row without a
// self reference is evaluated once. A cyclic component runs a worklist fixpoint
// from unknown: a reference into the component stays unresolved until its target
// settles, so alternative sources outside the cycle can still make a row ready
// while the cycle itself can never be read as satisfied. Once a target settles,
// its stable cause set replaces the cycle text so the real blocker stays
// traceable through the rest of the component and its downstream.
func (r *capabilityPathResolver) resolveComponent(component []int64) {
	if len(component) == 1 {
		id := component[0]
		selfReferenced := false
		for _, dep := range r.dependencies[id] {
			if dep == id {
				selfReferenced = true
				break
			}
		}
		if !selfReferenced {
			r.evaluations[id] = r.evaluateRow(r.entriesByID[id])
			return
		}
	}

	r.activeCycle = make(map[int64]bool, len(component))
	for _, id := range component {
		r.activeCycle[id] = true
	}
	defer func() { r.activeCycle = nil }()

	dependents := make(map[int64][]int64, len(component))
	for _, id := range component {
		for _, dep := range r.dependencies[id] {
			if r.activeCycle[dep] {
				dependents[dep] = append(dependents[dep], id)
			}
		}
	}
	queue := make([]int64, 0, len(component))
	queued := make(map[int64]bool, len(component))
	for _, id := range component {
		r.evaluations[id] = capabilityCycleEvaluation(r.entriesByID[id])
		queue = append(queue, id)
		queued[id] = true
	}
	budget := capabilityCycleBudget(len(component))
	for len(queue) > 0 && budget > 0 {
		budget--
		id := queue[0]
		queue = queue[1:]
		queued[id] = false
		next := r.evaluateRow(r.entriesByID[id])
		if !capabilityEvaluationChanged(r.evaluations[id], next) {
			continue
		}
		r.evaluations[id] = next
		for _, dependent := range dependents[id] {
			if queued[dependent] {
				continue
			}
			queue = append(queue, dependent)
			queued[dependent] = true
		}
	}
	if len(queue) > 0 {
		// The component did not settle within budget. A definitive verdict must
		// survive: a row blocked by its own failed credential is not made unknown
		// by an unrelated neighbour that failed to converge. Only rows still
		// unknown fall back to the stable cycle message.
		for _, id := range component {
			if r.evaluations[id].readiness == CapabilityReadinessUnknown {
				r.evaluations[id] = capabilityCycleEvaluation(r.entriesByID[id])
			}
		}
	}
}

// pivotSession classifies one pivot name against both ledgers. Transport
// reporting and channel:<name> preconditions share it so an active channel row
// cannot read as usable while the foothold instance behind it is expired, lost,
// superseded or degraded.
func (r *capabilityPathResolver) pivotSession(name string) capabilityPivotSession {
	name = strings.ToLower(strings.TrimSpace(name))
	channelRow, hasChannel := r.channels["pivot/"+name]
	foothold, hasFoothold := r.footholds[name]
	out := capabilityPivotSession{}
	if hasChannel {
		out.channelID = channelRow.ID
		out.channelState = channelRow.State
		out.lastVerifiedAt = channelRow.LastVerifiedAt
	}
	if hasFoothold {
		out.footholdID = foothold.ID
		out.footholdState = foothold.State
		if out.lastVerifiedAt == nil {
			out.lastVerifiedAt = foothold.LastVerifiedAt
		}
	}
	switch {
	case hasChannel && (channelRow.State == "closed" || channelRow.State == "cleaned"):
		out.state = CapabilityTransportClosed
		out.reason = "本地传输会话已关闭；目标侧能力状态不变，恢复需重新建立通道"
		out.recovery = "重新执行 pivot_open，入口与目标仍须通过当前任务授权检查，再按同一通道使用能力"
	case hasChannel && capabilityChannelExpired(channelRow, r.now):
		out.state = CapabilityTransportClosed
		out.expired = true
		out.reason = "本地传输会话已过期回收；目标侧能力状态不变，恢复需重新建立通道"
		out.recovery = "重新执行 pivot_open，入口与目标仍须通过当前任务授权检查，再按同一通道使用能力"
	case hasChannel && channelRow.State == "cleanup_required":
		out.state = CapabilityTransportClosed
		out.reason = "本地传输会话等待清理，不作为可复用通道"
		out.recovery = "先完成通道清理，再按当前授权重新建立通道"
	case hasChannel && channelRow.State == "degraded":
		out.state = CapabilityTransportDegraded
		out.reason = "本地传输会话降级；当前可达性未知"
	case hasFoothold && (foothold.State == "expired" || foothold.State == "lost" || foothold.State == "superseded"):
		out.state = CapabilityTransportClosed
		out.reason = "立足点实例已关闭；目标侧能力状态不变，恢复需重新建立通道"
		if strings.Contains(foothold.HealthNote, "idle_timeout") {
			out.reason = "立足点因空闲回收关闭；目标侧能力状态不变，恢复需重新建立通道"
		}
		out.recovery = "重新执行 pivot_open，入口与目标仍须通过当前任务授权检查，再按同一通道使用能力"
	case hasFoothold && foothold.State == "degraded":
		out.state = CapabilityTransportDegraded
		out.reason = "立足点降级或认证依赖失效；当前可达性未知"
		if strings.TrimSpace(foothold.HealthNote) != "" {
			out.reason = strings.TrimSpace(foothold.HealthNote)
		}
	case hasChannel && (channelRow.State == "pending" || channelRow.State == "capability_unverified"):
		// An active foothold row does not verify the channel recorded on the
		// capability: until the channel itself is verified, the session stays
		// unknown instead of reading as reusable.
		out.state = CapabilityTransportUnknown
		out.reason = "本地传输会话状态为 " + channelRow.State + "；通道尚未验证，不能按可用通道使用"
		out.recovery = "完成通道验证并按当前任务授权复核入口实例后再使用该能力"
	case (hasChannel && (channelRow.State == "active" || channelRow.State == "verified")) ||
		(hasFoothold && foothold.State == "active"):
		out.state = CapabilityTransportAvailable
		out.reason = "本地传输会话存在；实际可达性以本次执行结果为准"
	default:
		out.state = CapabilityTransportUnknown
		out.needsHuman = true
		switch {
		case hasChannel:
			out.reason = "通道状态为 " + channelRow.State + "；当前可达性未知"
		case hasFoothold:
			out.reason = "立足点状态为 " + foothold.State + "；当前可达性未知"
		default:
			out.reason = "能力记录引用的通道没有对应台账行；当前可达性未知"
		}
		out.recovery = "缺少通道或立足点记录，无法确认入口与授权；由操作者核对后人工重建"
	}
	return out
}

func (r *capabilityPathResolver) transport(entry CapabilityEntry) CapabilityTransport {
	channel := strings.ToLower(strings.TrimSpace(entry.Channel))
	out := CapabilityTransport{Channel: channel}
	switch {
	case channel == "", channel == CapabilityChannelUnknown:
		out.Channel = CapabilityChannelUnknown
		out.State = CapabilityTransportUnknown
		out.Reason = "未记录实际执行通道；不依据主体地址推断可达性"
		return out
	case channel == CapabilityChannelDirect:
		out.State = CapabilityTransportDirect
		out.Reason = "直连通道没有本地会话可回收；就绪状态依据能力台账和最近验证记录"
		return out
	case strings.HasPrefix(channel, CapabilityChannelPrefix):
	default:
		out.State = CapabilityTransportUnknown
		out.Reason = "无法识别的通道记录"
		return out
	}
	session := r.pivotSession(strings.TrimPrefix(channel, CapabilityChannelPrefix))
	out.State = session.state
	out.Reason = session.reason
	out.Recovery = session.recovery
	out.NeedsHuman = session.needsHuman
	out.ChannelID = session.channelID
	out.ChannelState = session.channelState
	out.FootholdID = session.footholdID
	out.FootholdState = session.footholdState
	out.LastVerifiedAt = session.lastVerifiedAt
	return r.applyEntryInstance(entry, out)
}

// applyEntryInstance compares the instance recorded on the capability with the
// entry instance that is current for its pivot. A rebuilt entry keeps the old
// capability held, but the old instance must be re-verified before the row can
// read as ready.
func (r *capabilityPathResolver) applyEntryInstance(entry CapabilityEntry, transport CapabilityTransport) CapabilityTransport {
	recorded := strings.TrimSpace(entry.Instance)
	if recorded == "" || transport.State != CapabilityTransportAvailable {
		return transport
	}
	name := capabilityPathPivotName(entry.Channel)
	if name == "" {
		return transport
	}
	kind, value := splitCapabilityInstance(recorded)
	// channel:<id> and credential:<id> name the rows that recorded the
	// capability, not the entry instance. Their lifecycle is already reflected
	// by the channel transport state, so they are not fingerprints.
	if kind == "channel" || kind == "credential" {
		return transport
	}
	current, ok := r.footholds[strings.ToLower(name)]
	if !ok {
		transport.State = CapabilityTransportUnknown
		transport.Reason = "能力记录了入口实例 " + recorded + "，当前通道没有可核对的立足点实例"
		transport.Recovery = "按当前任务授权重新建立入口并复核实例后再使用该能力"
		return transport
	}
	if kind == "foothold" {
		currentID := strconv.FormatInt(current.ID, 10)
		// One pivot session can register several foothold rows on different
		// targets; the epoch identifies the session, the row only the endpoint.
		// Equal non-zero epochs are the same instance even when another target
		// row is newer. Zero epochs are legacy rows and keep the id comparison.
		if recordedRow, found := r.footholdIDs[value]; found &&
			recordedRow.InstanceEpoch != 0 && current.InstanceEpoch != 0 &&
			recordedRow.InstanceEpoch == current.InstanceEpoch {
			return transport
		}
		if value != currentID {
			transport.State = CapabilityTransportUnknown
			transport.Reason = "能力记录于入口实例 foothold:" + value + "，当前入口实例为 foothold:" + currentID +
				"；旧实例未经复核，不能按当前入口使用"
			transport.Recovery = "在当前入口实例重新执行该能力并更新验证时间后再使用"
		}
		return transport
	}
	fingerprint := strings.TrimSpace(current.EntryFingerprint)
	if fingerprint == "" || !strings.EqualFold(fingerprint, value) {
		transport.State = CapabilityTransportUnknown
		transport.Reason = "能力记录的入口实例 " + recorded + " " + "与当前入口实例不一致或无法核对；旧实例未经复核"
		transport.Recovery = "在当前入口实例重新执行该能力并更新验证时间后再使用"
	}
	return transport
}

func capabilityPathPivotName(channel string) string {
	channel = strings.ToLower(strings.TrimSpace(channel))
	if !strings.HasPrefix(channel, CapabilityChannelPrefix) {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(channel, CapabilityChannelPrefix))
}

// splitCapabilityInstance separates a recorded foothold id or source reference
// from a free-form instance fingerprint. A bare number is a foothold id,
// matching the ledger tool's instance parameter; channel:<id> and
// credential:<id> name the rows that recorded the capability.
func splitCapabilityInstance(instance string) (string, string) {
	instance = strings.TrimSpace(instance)
	if id, ok := strings.CutPrefix(instance, "foothold:"); ok {
		id = strings.TrimSpace(id)
		if _, err := strconv.ParseInt(id, 10, 64); err == nil {
			return "foothold", id
		}
		return "fingerprint", instance
	}
	for _, kind := range []string{"channel", "credential"} {
		if id, ok := strings.CutPrefix(instance, kind+":"); ok {
			id = strings.TrimSpace(id)
			if id != "" {
				return kind, id
			}
		}
	}
	if _, err := strconv.ParseInt(instance, 10, 64); err == nil {
		return "foothold", instance
	}
	return "fingerprint", instance
}

// capabilityCandidates returns the ledger rows a capability reference resolves
// to. A name-only ref covers every subject that recorded that capability, since
// they are alternative sources; a name@subject ref covers exactly one key.
func (r *capabilityPathResolver) capabilityCandidates(ref string) []CapabilityEntry {
	kind, value, ok := strings.Cut(strings.TrimSpace(ref), ":")
	if !ok || !strings.EqualFold(strings.TrimSpace(kind), "capability") || strings.TrimSpace(value) == "" {
		return nil
	}
	name, subject, hasSubject := strings.Cut(value, "@")
	if !hasSubject {
		return r.byCapability[strings.ToLower(strings.TrimSpace(name))]
	}
	return r.entries[capabilityPathKey(name, subject)]
}

func (r *capabilityPathResolver) precondition(ref string) CapabilityPrecondition {
	ref = strings.TrimSpace(ref)
	out := CapabilityPrecondition{Ref: ref, State: PreconditionUnknown}
	kind, value, ok := strings.Cut(ref, ":")
	if !ok || strings.TrimSpace(value) == "" {
		out.Kind = "unknown"
		out.Detail = "条件引用需要 <kind>:<value> 形式"
		return out
	}
	out.Kind = strings.ToLower(strings.TrimSpace(kind))
	switch out.Kind {
	case "capability":
		candidates := r.capabilityCandidates(ref)
		if len(candidates) == 0 {
			if _, _, hasSubject := strings.Cut(value, "@"); hasSubject {
				out.Detail = "能力账本没有该能力与主体的组合"
			} else {
				out.Detail = "没有已持有的同名能力"
			}
			return out
		}
		out.State, out.Detail, out.cycle = r.capabilityReferenceState(candidates)
		return out
	case "credential":
		id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			out.Detail = "凭据引用需要凭据编号"
			return out
		}
		credential, exists := r.credentials[id]
		if !exists {
			out.Detail = "凭据账本没有该编号"
			return out
		}
		switch credential.Health {
		case "ok":
			out.State = PreconditionSatisfied
		case "locked", "failed":
			out.State = PreconditionExpired
			out.Detail = "凭据健康状态为 " + credential.Health + "，重新认证前不可复用"
		case "unknown", "":
			out.Detail = "凭据尚未验证"
		default:
			out.State = PreconditionExpired
			out.Detail = "凭据健康状态为 " + credential.Health + "，重新认证前不可复用"
		}
		// A locked, failed or otherwise invalid credential stays expired even
		// while its cooldown runs. A healthy credential in cooldown gets its own
		// state instead of being downgraded to unmet.
		if out.State != PreconditionExpired && credential.CooldownUntil != nil && credential.CooldownUntil.After(r.now) {
			out.State = PreconditionCoolingDown
			out.Detail = "凭据处于冷却期，冷却结束前不得再次认证"
		}
		return out
	case "channel":
		// The channel row alone does not describe the local session: the
		// foothold instance behind it can be expired, lost, superseded or
		// degraded while the channel still reads verified. Use the same
		// lifecycle classification as the recorded transport.
		session := r.pivotSession(value)
		switch session.state {
		case CapabilityTransportAvailable:
			out.State = PreconditionSatisfied
		case CapabilityTransportClosed:
			if session.expired {
				out.State = PreconditionExpired
			} else {
				out.State = PreconditionTransportClosed
			}
			out.Detail = session.reason
		default:
			out.Detail = session.reason
		}
		return out
	case "foothold":
		foothold, exists := r.footholdIDs[strings.TrimSpace(value)]
		if !exists {
			out.Detail = "立足点台账没有该编号"
			return out
		}
		switch foothold.State {
		case "active":
			out.State = PreconditionSatisfied
		case "expired", "lost", "superseded":
			out.State = PreconditionTransportClosed
			out.Detail = "立足点状态为 " + foothold.State
		default:
			out.Detail = "立足点状态为 " + foothold.State
		}
		return out
	default:
		out.Detail = "无法识别的条件类型"
		return out
	}
}

// capabilityReferenceState maps the referenced rows' own readiness onto the
// precondition vocabulary. A held row whose transport is closed or whose own
// conditions are unmet or expired does not satisfy the reference.
func (r *capabilityPathResolver) capabilityReferenceState(candidates []CapabilityEntry) (string, string, bool) {
	bestState, bestDetail := "", ""
	cyclic := false
	for _, candidate := range candidates {
		evaluation := r.evaluate(candidate)
		reason := evaluation.reason
		if r.activeCycle[candidate.ID] {
			// A row inside the component being settled can still change, but a
			// definitive blocker must keep its actual cause: a locked credential
			// has to reach the other side of the cycle and its downstream. The
			// cause set is stable, so two rows cannot append each other's text.
			reason = capabilityPropagationDetail(candidate, evaluation)
		}
		state, detail := PreconditionUnknown, reason
		switch evaluation.readiness {
		case CapabilityReadinessReady:
			return PreconditionSatisfied, "", false
		case CapabilityReadinessBlocked:
			state = PreconditionUnmet
		case CapabilityReadinessPending:
			state = PreconditionUnmet
			if detail == "" {
				detail = "被依赖的能力仍未取得"
			}
		case CapabilityReadinessInactive:
			state = PreconditionExpired
			detail = "被依赖的能力已关闭"
			if reason := strings.TrimSpace(evaluation.reason); reason != "" {
				detail += "：" + reason
			}
		case CapabilityReadinessTransportClosed:
			state = PreconditionTransportClosed
		}
		if evaluation.cycle && evaluation.readiness == CapabilityReadinessUnknown {
			// A circular reference stays unknown even when the referenced row is
			// only required; "required" must not turn an undecidable cycle into a
			// definite unmet condition.
			cyclic = true
			state = PreconditionUnknown
			if strings.TrimSpace(detail) == "" {
				detail = reason
			}
		} else if state == PreconditionUnknown && candidate.Status == CapabilityRequired {
			// A row that is only required is definitely not available, even when
			// its own readiness cannot be evaluated further.
			state = PreconditionUnmet
			if strings.TrimSpace(detail) == "" {
				detail = "被依赖的能力 " + candidate.Capability + "@" + candidate.Subject + " 仍为 required"
			}
		}
		if strings.TrimSpace(detail) == "" {
			detail = "被依赖的能力 " + candidate.Capability + "@" + candidate.Subject + " 当前无法确认就绪"
		}
		if capabilityPreconditionRank(state) > capabilityPreconditionRank(bestState) {
			bestState, bestDetail = state, detail
		} else if bestDetail == "" {
			bestDetail = detail
		}
	}
	return bestState, bestDetail, cyclic
}

// capabilityPreconditionRank orders the aggregated precondition states for a
// name-only reference. Candidates are alternative sources of one capability, so
// an unresolved source outranks a definitively unavailable one: the unknown
// source may still turn out usable, and one unusable source must not deny it.
// Among definitive states an unmet source outranks a closed or expired transport,
// which only ends that source's local session.
func capabilityPreconditionRank(state string) int {
	switch state {
	case PreconditionUnknown:
		return 3
	case PreconditionUnmet:
		return 2
	case PreconditionExpired:
		return 1
	case PreconditionCoolingDown, PreconditionTransportClosed:
		return 0
	default:
		return -1
	}
}

// capabilityInvalidationReadiness maps the controlled invalidation reason to a
// readiness verdict. A revoked credential or removed entry blocks the
// capability itself; an idle reclaim closes only the local transport; an
// instance change leaves the old capability unverified; a verified absence is a
// definitive negative. The free-text Reason never participates.
func capabilityInvalidationReadiness(entry CapabilityEntry) (string, string, bool) {
	switch entry.InvalidationReason {
	case "", CapabilityInvalidationNone:
		return "", "", false
	case CapabilityInvalidationCredentialRevoked:
		return CapabilityReadinessBlocked, "凭据已撤销；能力失效，重新认证并验证后再使用", true
	case CapabilityInvalidationEntryRemoved:
		return CapabilityReadinessBlocked, "入口已移除；能力不再可达，需按当前授权重新建立入口", true
	case CapabilityInvalidationIdleReclaim:
		return CapabilityReadinessTransportClosed, "本地传输会话空闲回收；目标侧能力状态不变，恢复需重新建立通道", true
	case CapabilityInvalidationInstanceChanged:
		return CapabilityReadinessUnknown, "入口实例已变化；旧实例上的能力未经复核，不能按当前入口使用", true
	case CapabilityInvalidationVerifiedAbsent:
		return CapabilityReadinessBlocked, "已验证该能力不存在；需有新证据才能重新登记为已持有", true
	default:
		return "", "", false
	}
}

func capabilityReadiness(entry CapabilityEntry, transport CapabilityTransport, preconditions []CapabilityPrecondition) (string, string) {
	if transport.State == CapabilityTransportClosed {
		return CapabilityReadinessTransportClosed, transport.Reason
	}
	unmet, expired, closed, unknown := false, false, false, false
	reasons := make([]string, 0, len(preconditions))
	seen := make(map[string]bool, len(preconditions))
	for _, precondition := range preconditions {
		switch precondition.State {
		case PreconditionUnmet, PreconditionCoolingDown:
			unmet = true
		case PreconditionExpired:
			expired = true
		case PreconditionTransportClosed:
			closed = true
		case PreconditionUnknown, PreconditionConflict:
			unknown = true
		}
		detail := precondition.Detail
		if precondition.State == PreconditionSatisfied || strings.TrimSpace(detail) == "" || seen[detail] {
			continue
		}
		seen[detail] = true
		reasons = append(reasons, detail)
	}
	// One join after the set dedup keeps this linear in the number of conditions;
	// re-joining the accumulated string per condition is quadratic.
	reason := strings.Join(reasons, "；")
	switch {
	case unmet:
		return CapabilityReadinessBlocked, reason
	case expired:
		return CapabilityReadinessBlocked, reason
	case unknown:
		// An unknown condition outranks a closed transport condition: with a
		// source still unconfirmed, the overall state stays unknown instead of
		// asserting that the capability is closed.
		return CapabilityReadinessUnknown, reason
	case closed:
		return CapabilityReadinessTransportClosed, reason
	case transport.State == CapabilityTransportUnknown || transport.State == CapabilityTransportDegraded:
		return CapabilityReadinessUnknown, transport.Reason
	case entry.Status == CapabilityHeld:
		return CapabilityReadinessReady, "已持有且记录的前置条件均已满足"
	case len(preconditions) > 0:
		return CapabilityReadinessPending, "前置条件已满足，能力仍未取得"
	default:
		return CapabilityReadinessUnknown, "记录为 required，但没有可判定的前置条件"
	}
}

func filterInferredCandidates(graph *AttackPathGraph, subject, capability string, limit int) ([]AttackPathEdge, bool) {
	labels := make(map[string]string, len(graph.Nodes))
	for _, node := range graph.Nodes {
		labels[node.ID] = node.Label
	}
	subject = strings.ToLower(strings.TrimSpace(subject))
	capability = strings.ToLower(strings.TrimSpace(capability))
	matches := func(edge AttackPathEdge) bool {
		if subject != "" {
			subjectMatch := strings.EqualFold(edge.From, subject) || strings.EqualFold(edge.To, subject) ||
				strings.Contains(strings.ToLower(labels[edge.From]), subject) ||
				strings.Contains(strings.ToLower(labels[edge.To]), subject)
			if !subjectMatch {
				return false
			}
		}
		if capability != "" {
			if !strings.Contains(strings.ToLower(labels[edge.From]), capability) &&
				!strings.Contains(strings.ToLower(labels[edge.To]), capability) {
				return false
			}
		}
		return true
	}
	out := make([]AttackPathEdge, 0, limit)
	truncated := false
	for _, edge := range graph.Edges {
		if edge.Assertion != AttackPathAssertionInferred || !matches(edge) {
			continue
		}
		if len(out) >= limit {
			truncated = true
			break
		}
		out = append(out, edge)
	}
	return out, truncated
}
