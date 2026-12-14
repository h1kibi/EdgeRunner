package agent

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Route wait states are a display and scheduling hint, not an execution
// decision. A waiting route is distinct from a dry route: no output yet does not
// mean the work is dead while a retry, human review, or budget boundary is open.
const (
	RouteWaitActive          = "active"
	RouteWaitReady           = "ready"
	RouteWaitHumanReview     = "waiting_for_human"
	RouteWaitDependency      = "waiting_on_dependency"
	RouteWaitRetry           = "waiting_on_retry"
	RouteWaitBudget          = "blocked_by_budget"
	RouteWaitFinished        = "finished"
	RouteWaitNotAssessed     = "not_assessed"
	routeWaitPriorityActive  = 6
	routeWaitPriorityHuman   = 5
	routeWaitPriorityDep     = 4
	routeWaitPriorityRetry   = 3
	routeWaitPriorityBudget  = 2
	routeWaitPriorityReady   = 1
	routeWaitPriorityDone    = 0
	routeWaitPriorityUnknown = -1
)

// routeWait is one intent's explicit waiting condition. Statuses mirror the
// WP5 vocabulary: satisfied/ready, waiting, unknown, conflict and expired are
// represented by the state plus the reason; the planner never has to infer them
// from a missing checkpoint.
type routeWait struct {
	State  string
	Reason string
	Until  *time.Time
	// Priority orders simultaneous intents on one route. Higher wins.
	Priority int
}

func (w routeWait) Active() bool {
	return w.State != "" && w.State != RouteWaitFinished && w.State != RouteWaitNotAssessed
}

// intentRouteWait derives the wait state from persisted intent state and retry
// metadata. An open intent with a future retry_unix is waiting, not dry; a
// paused intent is waiting for a human, not an exhausted route.
func intentRouteWait(n *db.Node, now time.Time) routeWait {
	if n == nil {
		return routeWait{State: RouteWaitNotAssessed, Priority: routeWaitPriorityUnknown}
	}
	switch n.State {
	case "running":
		return routeWait{State: RouteWaitActive, Reason: "执行中", Priority: routeWaitPriorityActive}
	case "paused":
		reason := intentPausedReason(n.Payload)
		if reason == "" {
			reason = "等待人工处理"
		}
		return routeWait{State: RouteWaitHumanReview, Reason: reason, Priority: routeWaitPriorityHuman}
	case "open":
		if state, reason := intentDependencyWait(n.Payload); state != "" {
			switch state {
			case db.IntentDependencyWaitingForHuman, db.IntentDependencyConflict:
				if reason == "" {
					reason = "依赖需要人工复核"
				}
				return routeWait{State: RouteWaitHumanReview, Reason: reason, Priority: routeWaitPriorityHuman}
			case db.IntentDependencyExpired:
				if reason == "" {
					reason = "依赖已过期，需要重新验证"
				}
				return routeWait{State: RouteWaitDependency, Reason: reason, Priority: routeWaitPriorityDep}
			case db.IntentDependencyUnmet, db.IntentDependencyUnknown:
				if reason == "" {
					reason = "等待前置依赖满足"
				}
				return routeWait{State: RouteWaitDependency, Reason: reason, Priority: routeWaitPriorityDep}
			}
		}
		if until := intentRetryUntil(n.Payload); until != nil && until.After(now) {
			return routeWait{
				State: RouteWaitRetry, Reason: "模型或供应商退避中，等待重试",
				Until: until, Priority: routeWaitPriorityRetry,
			}
		}
		return routeWait{State: RouteWaitReady, Reason: "等待领取", Priority: routeWaitPriorityReady}
	case "done", "blocked", "exhausted", "stopped":
		return routeWait{State: RouteWaitFinished, Priority: routeWaitPriorityDone}
	default:
		return routeWait{State: RouteWaitNotAssessed, Priority: routeWaitPriorityUnknown}
	}
}

func intentPausedReason(payload json.RawMessage) string {
	var p struct {
		PausedReason string `json:"paused_reason"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return ""
	}
	return strings.TrimSpace(p.PausedReason)
}

func intentRetryUntil(payload json.RawMessage) *time.Time {
	var p struct {
		RetryUnix int64 `json:"retry_unix"`
	}
	if json.Unmarshal(payload, &p) != nil || p.RetryUnix <= 0 {
		return nil
	}
	value := time.Unix(p.RetryUnix, 0).UTC()
	return &value
}

// intentDependencyWait reads the last persisted dependency evaluation. Only the
// states the scheduler refuses to claim are returned; ready/satisfied intents
// are handled by the normal open-intent path.
func intentDependencyWait(payload json.RawMessage) (string, string) {
	var p struct {
		DependencyStatus *struct {
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"dependency_status"`
	}
	if json.Unmarshal(payload, &p) != nil || p.DependencyStatus == nil {
		return "", ""
	}
	state := strings.TrimSpace(p.DependencyStatus.State)
	switch state {
	case db.IntentDependencyWaitingForHuman, db.IntentDependencyConflict, db.IntentDependencyExpired,
		db.IntentDependencyUnmet, db.IntentDependencyUnknown:
		return state, strings.TrimSpace(p.DependencyStatus.Reason)
	default:
		return "", ""
	}
}

// betterWait keeps the most important condition when several intents share a
// route. A human block outranks a retry; a retry outranks an unclaimed intent;
// a finished route is only reported when nothing else is live.
func betterWait(current, next routeWait) routeWait {
	if next.Priority > current.Priority {
		return next
	}
	return current
}

// routeBudgetRemaining projects remaining budget per bounded dimension. A zero
// limit means unlimited and is omitted so the planner cannot read it as zero
// remaining. Budget is a historical planning signal, not a kill switch.
func routeBudgetRemaining(budget db.RouteBudget, used db.RouteBudgetUsed) map[string]map[string]int64 {
	out := map[string]map[string]int64{}
	add := func(name string, limit, spent int64) {
		if limit <= 0 {
			return
		}
		remaining := limit - spent
		if remaining < 0 {
			remaining = 0
		}
		out[name] = map[string]int64{"limit": limit, "used": spent, "remaining": remaining}
	}
	add("tool_calls", int64(budget.MaxToolCalls), int64(used.ToolCalls))
	add("input_tokens", int64(budget.MaxInputTokens), int64(used.InputTokens))
	add("wall_seconds", int64(budget.MaxWallSeconds), used.WallMS/1000)
	if len(out) == 0 {
		return nil
	}
	return out
}

// routeBudgetExhausted reports the first exhausted dimension using the same
// helper the runtime uses, so planner display and enforcement agree.
func routeBudgetExhausted(budget db.RouteBudget, used db.RouteBudgetUsed) (string, int64, int64) {
	return db.RouteBudgetExhausted(budget, used)
}
