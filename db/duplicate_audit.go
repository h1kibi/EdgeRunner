package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// DuplicateActionSample is one tool call paired with the result that followed it.
// The audit only reads persisted activity; it never blocks or reshapes a call.
type DuplicateActionSample struct {
	ID          int64
	NodeID      int64
	Worker      string
	Tool        string
	ToolUseID   string
	Detail      string
	Result      string
	IsError     bool
	HasResult   bool
	ResultError bool
	// Target/Identity/Instance/Channel are parsed from the action input where
	// present. They join the grouping key so the same parameters against another
	// target or identity are not reported as a duplicate.
	Target   string
	Identity string
	Instance string
	Channel  string
	At       time.Time
}

// DuplicateAuditItem summarizes one (scope, tool, normalized parameters) group.
// Candidate repeats are what a parameters-only gate would block; annotated
// repeats are the subset whose result was also identical.
type DuplicateAuditItem struct {
	Tool            string `json:"tool"`
	IntentID        int64  `json:"intent_id,omitempty"`
	Worker          string `json:"worker,omitempty"`
	Target          string `json:"target,omitempty"`
	Identity        string `json:"identity,omitempty"`
	Instance        string `json:"instance,omitempty"`
	Channel         string `json:"channel,omitempty"`
	Occurrences     int    `json:"occurrences"`
	CandidateRepeat int    `json:"candidate_repeats"`
	WouldBlock      int    `json:"would_block"`
	FalseBlock      int    `json:"false_block"`
	Unassessed      int    `json:"unassessed"`
	FirstActionID   int64  `json:"first_action_id"`
	LastActionID    int64  `json:"last_action_id"`
}

// DuplicateAuditReport is a shadow replay of the deterministic duplicate rule.
// It reports what the rule would have blocked, never what would have happened if
// the blocked call had never run.
type DuplicateAuditReport struct {
	TaskID           int64                `json:"task_id"`
	SampleActions    int                  `json:"sample_actions"`
	EvaluatedActions int                  `json:"evaluated_actions"`
	CandidateRepeats int                  `json:"candidate_repeats"`
	WouldBlock       int                  `json:"would_block"`
	Annotated        int                  `json:"annotated"`
	FalseBlocks      int                  `json:"false_blocks"`
	Unassessed       int                  `json:"unassessed"`
	Runs             int                  `json:"runs"`
	Method           string               `json:"method"`
	Note             string               `json:"note"`
	ItemsTotal       int                  `json:"items_total"`
	Truncated        bool                 `json:"truncated"`
	Items            []DuplicateAuditItem `json:"items"`
}

const (
	duplicateAuditDefaultLimit = 5000
	duplicateAuditMaxLimit     = 20000
	duplicateAuditMaxItems     = 20
)

// DuplicateActionAudit replays the last actions of one task. The sample is
// bounded; a truncated window is stated in the report so it cannot be read as a
// full task history.
func (d *DB) DuplicateActionAudit(taskID int64, limit int) (DuplicateAuditReport, error) {
	report := DuplicateAuditReport{
		TaskID: taskID,
		Method: "同一意图或同一 worker 内，以工具名与规范化参数生成候选重复；只有参数和结果摘要都一致才标注为确定性重复。",
		Note:   "只回放已发生动作，不能证明未发生的反事实结果；误拦项表示仅按参数判定会拦截、但结果不同的动作。本审计不会拦截任何请求。",
		Items:  []DuplicateAuditItem{},
	}
	if d == nil || taskID <= 0 {
		return report, errors.New("duplicate audit requires database and task id")
	}
	if limit <= 0 {
		limit = duplicateAuditDefaultLimit
	}
	if limit > duplicateAuditMaxLimit {
		limit = duplicateAuditMaxLimit
	}
	rows, err := d.Query(`
WITH recent AS (
  SELECT a.id, COALESCE(a.node_id,0) AS node_id, COALESCE(a.worker,'') AS worker,
         a.kind, COALESCE(a.tool,'') AS tool, COALESCE(a.tool_use_id,'') AS tool_use_id,
         a.is_error, COALESCE(a.detail,'') AS detail, a.created_at
    FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id
   WHERE t.id=$1 AND a.kind IN ('tool_use','tool_result')
   ORDER BY a.id DESC LIMIT $2
)
SELECT id, node_id, worker, kind, tool, tool_use_id, is_error, detail, created_at
  FROM recent ORDER BY id`, taskID, limit)
	if err != nil {
		return report, err
	}
	defer rows.Close()

	samples := make([]DuplicateActionSample, 0, 128)
	byCall := map[string]int{}
	fetched := 0
	for rows.Next() {
		fetched++
		var id, nodeID int64
		var worker, kind, tool, toolUseID, detail string
		var isError bool
		var createdAt time.Time
		if err := rows.Scan(&id, &nodeID, &worker, &kind, &tool, &toolUseID, &isError, &detail, &createdAt); err != nil {
			return report, err
		}
		if kind == "tool_use" {
			if tool == "" {
				continue
			}
			target, identity, instance, channel := duplicateSampleContext(detail)
			samples = append(samples, DuplicateActionSample{
				ID: id, NodeID: nodeID, Worker: worker, Tool: tool,
				ToolUseID: toolUseID, Detail: detail, At: createdAt,
				Target: target, Identity: identity, Instance: instance, Channel: channel,
			})
			if toolUseID != "" {
				byCall[toolUseID] = len(samples) - 1
			}
			continue
		}
		if toolUseID == "" {
			continue
		}
		if i, ok := byCall[toolUseID]; ok && !samples[i].HasResult {
			samples[i].HasResult = true
			samples[i].Result = detail
			samples[i].ResultError = isError
		}
	}
	if err := rows.Err(); err != nil {
		return report, err
	}
	analysis := analyzeDuplicateActions(samples)
	report.SampleActions = analysis.SampleActions
	report.EvaluatedActions = analysis.EvaluatedActions
	report.CandidateRepeats = analysis.CandidateRepeats
	report.WouldBlock = analysis.WouldBlock
	report.Annotated = analysis.Annotated
	report.FalseBlocks = analysis.FalseBlocks
	report.Unassessed = analysis.Unassessed
	report.Runs = analysis.Runs
	report.ItemsTotal = analysis.ItemsTotal
	report.Truncated = analysis.Truncated
	report.Items = analysis.Items
	if fetched >= limit {
		report.Note += fmt.Sprintf(" 本次只回放最近 %d 条工具动作/结果，窗口外动作未评估。", limit)
	}
	return report, nil
}

// DuplicateActionAuditForExploration resolves the task bound to one exploration
// and returns the shadow duplicate report. It is a read-only receipt for the
// planner/worker; it never blocks a call.
func (s *ExplorationStore) DuplicateActionAuditForExploration(limit int) (DuplicateAuditReport, error) {
	if s == nil || s.db == nil || s.expID <= 0 {
		return DuplicateAuditReport{}, errors.New("duplicate audit requires an exploration")
	}
	var taskID int64
	if err := s.db.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 ORDER BY id LIMIT 1`, s.expID).Scan(&taskID); err != nil {
		return DuplicateAuditReport{}, err
	}
	return s.db.DuplicateActionAudit(taskID, limit)
}

// AnalyzeDuplicateActions is the pure replay used by the database loader and by
// tests. It does not depend on time or a live run: the signature is the action
// parameters, and the result is the second annotation needed before a repeat is
// called deterministic.
func AnalyzeDuplicateActions(samples []DuplicateActionSample) DuplicateAuditReport {
	return analyzeDuplicateActions(samples)
}

func analyzeDuplicateActions(samples []DuplicateActionSample) DuplicateAuditReport {
	report := DuplicateAuditReport{
		SampleActions: len(samples),
		Method:        "同一意图或同一 worker 内，以工具名与规范化参数生成候选重复；只有参数和结果摘要都一致才标注为确定性重复。",
		Note:          "只回放已发生动作，不能证明未发生的反事实结果；误拦项表示仅按参数判定会拦截、但结果不同的动作。本审计不会拦截任何请求。",
		Items:         []DuplicateAuditItem{},
	}
	type groupKey struct {
		scope    string
		tool     string
		params   string
		target   string
		identity string
		instance string
		channel  string
		atBucket int64
	}
	type group struct {
		item  DuplicateAuditItem
		first *sampleResult
	}
	groups := map[groupKey]*group{}
	order := make([]groupKey, 0)
	scopes := map[string]bool{}
	for _, sample := range samples {
		params, ok := canonicalActionParams(sample.Detail)
		if !ok {
			report.Unassessed++
			continue
		}
		report.EvaluatedActions++
		scope := fmt.Sprintf("%d", sample.NodeID)
		if sample.NodeID <= 0 {
			scope = "worker:" + sample.Worker
		}
		scopes[scope] = true
		atBucket := int64(0)
		if !sample.At.IsZero() {
			atBucket = sample.At.Truncate(10 * time.Minute).Unix()
		}
		key := groupKey{
			scope: scope, tool: sample.Tool, params: params,
			target: sample.Target, identity: sample.Identity,
			instance: sample.Instance, channel: sample.Channel, atBucket: atBucket,
		}
		g, exists := groups[key]
		if !exists {
			g = &group{item: DuplicateAuditItem{
				Tool: sample.Tool, IntentID: sample.NodeID, Worker: sample.Worker,
				Target: sample.Target, Identity: sample.Identity,
				Instance: sample.Instance, Channel: sample.Channel,
				FirstActionID: sample.ID, LastActionID: sample.ID,
			}}
			groups[key] = g
			order = append(order, key)
		}
		g.item.Occurrences++
		g.item.LastActionID = sample.ID
		if !sample.HasResult {
			report.Unassessed++
			g.item.Unassessed++
			continue
		}
		result := resultDigest(sample.Result, sample.ResultError)
		if g.first == nil {
			g.first = result
			continue
		}
		report.CandidateRepeats++
		g.item.CandidateRepeat++
		if g.first.hash == result.hash {
			report.WouldBlock++
			report.Annotated++
			g.item.WouldBlock++
			continue
		}
		// A parameters-only rule would have blocked this call although the target
		// returned a different observable result. That is the shadow false block.
		report.FalseBlocks++
		g.item.FalseBlock++
	}
	report.Runs = len(scopes)
	for _, key := range order {
		g := groups[key]
		if g.item.CandidateRepeat == 0 && g.item.Unassessed == 0 {
			continue
		}
		report.Items = append(report.Items, g.item)
	}
	sort.Slice(report.Items, func(i, j int) bool {
		if report.Items[i].CandidateRepeat != report.Items[j].CandidateRepeat {
			return report.Items[i].CandidateRepeat > report.Items[j].CandidateRepeat
		}
		if report.Items[i].LastActionID != report.Items[j].LastActionID {
			return report.Items[i].LastActionID > report.Items[j].LastActionID
		}
		return report.Items[i].Tool < report.Items[j].Tool
	})
	report.ItemsTotal = len(report.Items)
	if len(report.Items) > duplicateAuditMaxItems {
		report.Items = report.Items[:duplicateAuditMaxItems]
		report.Truncated = true
	}
	return report
}

type sampleResult struct {
	hash string
}

// resultDigest hashes the exact result text plus the error flag. A missing body
// cannot be called equal to an empty body: only a present result reaches here.
func resultDigest(result string, isError bool) *sampleResult {
	sum := sha256.Sum256([]byte(strings.TrimSpace(result)))
	prefix := "ok\x00"
	if isError {
		prefix = "err\x00"
	}
	return &sampleResult{hash: prefix + hex.EncodeToString(sum[:])}
}

// duplicateSampleContext extracts the target, identity, instance and channel
// labels a tool input carries. Missing fields stay empty and still group
// consistently; a different value never shares a duplicate key.
func duplicateSampleContext(detail string) (target, identity, instance, channel string) {
	var root any
	if err := json.Unmarshal([]byte(strings.TrimSpace(detail)), &root); err != nil {
		return "", "", "", ""
	}
	values := map[string]string{}
	var walk func(any)
	walk = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				item := v[key]
				lower := strings.ToLower(strings.TrimSpace(key))
				if _, exists := values[lower]; !exists {
					switch scalar := item.(type) {
					case string:
						if strings.TrimSpace(scalar) != "" {
							values[lower] = strings.TrimSpace(scalar)
						}
					case float64, json.Number, bool:
						values[lower] = fmt.Sprint(scalar)
					}
				}
				walk(item)
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(root)
	pick := func(keys ...string) string {
		for _, key := range keys {
			if value := strings.TrimSpace(values[strings.ToLower(key)]); value != "" {
				return value
			}
		}
		return ""
	}
	return pick("target", "target_host", "host", "url", "endpoint"),
		pick("identity", "user", "username", "credential_id", "credential"),
		pick("instance", "pivot", "foothold", "instance_epoch"),
		pick("channel", "channel_name", "pivot", "mode")
}

// canonicalActionParams normalizes a tool input for comparison. JSON objects are
// re-encoded so key order and insignificant whitespace do not split one action
// into two signatures. Non-JSON text is whitespace-trimmed.
func canonicalActionParams(detail string) (string, bool) {
	trimmed := strings.TrimSpace(detail)
	if trimmed == "" {
		return "", false
	}
	var decoded any
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return trimmed, true
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		return trimmed, true
	}
	return string(encoded), true
}
