package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Business health statuses. "anomaly" means the observation differs from the
// baseline and needs review; it does not prove degradation or causality.
const (
	BusinessHealthBaseline   = "baseline"
	BusinessHealthNormal     = "normal"
	BusinessHealthAnomaly    = "anomaly"
	BusinessHealthProbeFail  = "probe_failed"
	BusinessHealthUnassessed = "not_assessed"
)

const (
	businessHealthTargetRunes = 512
	businessHealthCheckRunes  = 128
	businessHealthReasonRunes = 1000
	businessHealthJSONBytes   = 64 << 10
	businessHealthListDefault = 50
	businessHealthListMax     = 200
)

// BusinessHealthObservation is the bounded, non-secret summary of one low-impact
// check. Body previews are truncated by the caller before they reach this record.
type BusinessHealthObservation struct {
	Status      int    `json:"status,omitempty"`
	BodyBytes   int    `json:"body_bytes,omitempty"`
	BodySHA256  string `json:"body_sha256,omitempty"`
	BodyPreview string `json:"body_preview,omitempty"`
	LatencyMS   int64  `json:"latency_ms,omitempty"`
	Error       string `json:"error,omitempty"`
}

// BusinessHealthCheck is one baseline or re-check row. Baseline repeats the
// observation the check was compared against so the judgement stays auditable
// after the baseline row is rotated.
type BusinessHealthCheck struct {
	ID           int64          `json:"id"`
	TaskID       int64          `json:"task_id"`
	Target       string         `json:"target"`
	CheckName    string         `json:"check_name"`
	Kind         string         `json:"kind"`
	Baseline     map[string]any `json:"baseline"`
	Observed     map[string]any `json:"observed"`
	Status       string         `json:"status"`
	Reason       string         `json:"reason"`
	EvidenceRefs []string       `json:"evidence_refs"`
	LatencyMS    int64          `json:"latency_ms"`
	CheckedAt    time.Time      `json:"checked_at"`
}

// BusinessHealthSummary counts the persisted checks. UnreviewedAnomalies counts
// target/check pairs with an anomaly that has not been followed by a normal
// check. A failed or unassessed probe does not resolve an earlier anomaly.
// LatestProbeFailed and LatestNotAssessed count the newest check per signal, so
// a report can distinguish "all checks completed" from "the only checks failed
// to run" instead of treating both as healthy.
type BusinessHealthSummary struct {
	Total               int `json:"total"`
	Baselines           int `json:"baselines"`
	Normal              int `json:"normal"`
	Anomaly             int `json:"anomaly"`
	ProbeFailed         int `json:"probe_failed"`
	NotAssessed         int `json:"not_assessed"`
	UnreviewedAnomalies int `json:"unreviewed_anomalies"`
	LatestProbeFailed   int `json:"latest_probe_failed"`
	LatestNotAssessed   int `json:"latest_not_assessed"`
}

const businessHealthCols = `id, task_id, target, check_name, kind, baseline, observed,
 status, reason, evidence_refs, latency_ms, checked_at`

func normalizeBusinessHealthTarget(target, check string) (string, string, error) {
	target = strings.TrimSpace(target)
	check = strings.TrimSpace(check)
	if target == "" {
		return "", "", errors.New("业务健康检查需要 target")
	}
	if len([]rune(target)) > businessHealthTargetRunes {
		return "", "", fmt.Errorf("业务健康 target 超过 %d 个字符", businessHealthTargetRunes)
	}
	if check == "" {
		check = "default"
	}
	if len([]rune(check)) > businessHealthCheckRunes {
		return "", "", fmt.Errorf("业务健康检查名超过 %d 个字符", businessHealthCheckRunes)
	}
	return target, check, nil
}

func marshalBusinessHealthJSON(field string, value map[string]any, refs []string) (string, string, error) {
	if value == nil {
		value = map[string]any{}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return "", "", fmt.Errorf("业务健康 %s 编码失败: %w", field, err)
	}
	if len(raw) > businessHealthJSONBytes {
		return "", "", fmt.Errorf("业务健康 %s 超过 %d 字节", field, businessHealthJSONBytes)
	}
	if refs == nil {
		refs = []string{}
	}
	rawRefs, err := json.Marshal(refs)
	if err != nil {
		return "", "", fmt.Errorf("业务健康 evidence_refs 编码失败: %w", err)
	}
	if len(rawRefs) > businessHealthJSONBytes {
		return "", "", fmt.Errorf("业务健康 evidence_refs 超过 %d 字节", businessHealthJSONBytes)
	}
	return string(raw), string(rawRefs), nil
}

func scanBusinessHealthCheck(sc interface{ Scan(...any) error }) (BusinessHealthCheck, error) {
	var row BusinessHealthCheck
	var baseline, observed, refs []byte
	if err := sc.Scan(&row.ID, &row.TaskID, &row.Target, &row.CheckName, &row.Kind,
		&baseline, &observed, &row.Status, &row.Reason, &refs, &row.LatencyMS, &row.CheckedAt); err != nil {
		return BusinessHealthCheck{}, err
	}
	if err := json.Unmarshal(baseline, &row.Baseline); err != nil {
		return BusinessHealthCheck{}, err
	}
	if err := json.Unmarshal(observed, &row.Observed); err != nil {
		return BusinessHealthCheck{}, err
	}
	if err := json.Unmarshal(refs, &row.EvidenceRefs); err != nil {
		return BusinessHealthCheck{}, err
	}
	if row.Baseline == nil {
		row.Baseline = map[string]any{}
	}
	if row.Observed == nil {
		row.Observed = map[string]any{}
	}
	if row.EvidenceRefs == nil {
		row.EvidenceRefs = []string{}
	}
	return row, nil
}

func (d *DB) insertBusinessHealthCheck(row BusinessHealthCheck) (BusinessHealthCheck, error) {
	if d == nil {
		return BusinessHealthCheck{}, errors.New("database unavailable")
	}
	if row.TaskID <= 0 {
		return BusinessHealthCheck{}, errors.New("业务健康检查需要任务 id")
	}
	target, check, err := normalizeBusinessHealthTarget(row.Target, row.CheckName)
	if err != nil {
		return BusinessHealthCheck{}, err
	}
	row.Target, row.CheckName = target, check
	if row.Kind != BusinessHealthBaseline && row.Kind != "check" {
		return BusinessHealthCheck{}, fmt.Errorf("业务健康 kind %q 不受支持", row.Kind)
	}
	row.Status = strings.ToLower(strings.TrimSpace(row.Status))
	switch row.Status {
	case BusinessHealthBaseline, BusinessHealthNormal, BusinessHealthAnomaly,
		BusinessHealthProbeFail, BusinessHealthUnassessed:
	default:
		return BusinessHealthCheck{}, fmt.Errorf("业务健康状态 %q 不受支持", row.Status)
	}
	if row.Kind == BusinessHealthBaseline && row.Status != BusinessHealthBaseline {
		return BusinessHealthCheck{}, errors.New("基线记录的状态必须是 baseline")
	}
	if row.Kind == "check" && row.Status == BusinessHealthBaseline {
		return BusinessHealthCheck{}, errors.New("复查记录不能使用 baseline 状态")
	}
	row.Reason = strings.TrimSpace(row.Reason)
	if len([]rune(row.Reason)) > businessHealthReasonRunes {
		return BusinessHealthCheck{}, fmt.Errorf("业务健康原因超过 %d 个字符", businessHealthReasonRunes)
	}
	if row.LatencyMS < 0 {
		row.LatencyMS = 0
	}
	baseline, refs, err := marshalBusinessHealthJSON("baseline", row.Baseline, row.EvidenceRefs)
	if err != nil {
		return BusinessHealthCheck{}, err
	}
	observed, _, err := marshalBusinessHealthJSON("observed", row.Observed, nil)
	if err != nil {
		return BusinessHealthCheck{}, err
	}
	result, err := scanBusinessHealthCheck(d.QueryRow(`INSERT INTO task_business_health(
 task_id, target, check_name, kind, baseline, observed, status, reason, evidence_refs, latency_ms)
VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9::jsonb,$10)
RETURNING `+businessHealthCols,
		row.TaskID, target, check, row.Kind, baseline, observed, row.Status,
		row.Reason, refs, row.LatencyMS))
	if err != nil {
		return BusinessHealthCheck{}, err
	}
	return result, nil
}

// RecordBusinessHealthBaseline stores the observation later checks compare
// against. A new baseline replaces the comparison point for future checks but
// keeps the old row for audit.
func (d *DB) RecordBusinessHealthBaseline(taskID int64, target, check string, observed map[string]any, latencyMS int64, refs []string) (BusinessHealthCheck, error) {
	return d.insertBusinessHealthCheck(BusinessHealthCheck{
		TaskID: taskID, Target: target, CheckName: check, Kind: BusinessHealthBaseline,
		Baseline: observed, Observed: observed, Status: BusinessHealthBaseline,
		Reason: "低影响检查基线", EvidenceRefs: refs, LatencyMS: latencyMS,
	})
}

// RecordBusinessHealthCheck stores one re-check and the baseline it was compared
// with. The caller decides the classification; this layer only persists it.
func (d *DB) RecordBusinessHealthCheck(taskID int64, target, check string, baseline, observed map[string]any, status, reason string, latencyMS int64, refs []string) (BusinessHealthCheck, error) {
	return d.insertBusinessHealthCheck(BusinessHealthCheck{
		TaskID: taskID, Target: target, CheckName: check, Kind: "check",
		Baseline: baseline, Observed: observed, Status: status, Reason: reason,
		EvidenceRefs: refs, LatencyMS: latencyMS,
	})
}

// LatestBusinessHealthBaseline returns the newest baseline for one signal.
func (d *DB) LatestBusinessHealthBaseline(taskID int64, target, check string) (*BusinessHealthCheck, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("业务健康基线查询需要数据库与任务 id")
	}
	target, check, err := normalizeBusinessHealthTarget(target, check)
	if err != nil {
		return nil, err
	}
	row, err := scanBusinessHealthCheck(d.QueryRow(`SELECT `+businessHealthCols+`
FROM task_business_health
WHERE task_id=$1 AND target=$2 AND check_name=$3 AND kind='baseline'
ORDER BY checked_at DESC, id DESC LIMIT 1`, taskID, target, check))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// ListBusinessHealth returns the newest checks first.
func (d *DB) ListBusinessHealth(taskID int64, limit int) ([]BusinessHealthCheck, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("业务健康查询需要数据库与任务 id")
	}
	if limit <= 0 {
		limit = businessHealthListDefault
	}
	if limit > businessHealthListMax {
		limit = businessHealthListMax
	}
	rows, err := d.Query(`SELECT `+businessHealthCols+`
FROM task_business_health WHERE task_id=$1
ORDER BY checked_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BusinessHealthCheck, 0, limit)
	for rows.Next() {
		row, err := scanBusinessHealthCheck(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// SummarizeBusinessHealth counts all persisted rows and the newest row per
// target/check. The newest-row query makes a resolved anomaly visible without
// erasing its history.
func (d *DB) SummarizeBusinessHealth(taskID int64) (BusinessHealthSummary, error) {
	var out BusinessHealthSummary
	if d == nil || taskID <= 0 {
		return out, errors.New("业务健康汇总需要数据库与任务 id")
	}
	if err := d.QueryRow(`SELECT COUNT(*),
 COUNT(*) FILTER (WHERE status='baseline'),
 COUNT(*) FILTER (WHERE status='normal'),
 COUNT(*) FILTER (WHERE status='anomaly'),
 COUNT(*) FILTER (WHERE status='probe_failed'),
 COUNT(*) FILTER (WHERE status='not_assessed')
FROM task_business_health WHERE task_id=$1`, taskID).Scan(
		&out.Total, &out.Baselines, &out.Normal, &out.Anomaly,
		&out.ProbeFailed, &out.NotAssessed); err != nil {
		return out, err
	}
	if err := d.QueryRow(`WITH latest AS (
  SELECT target, check_name,
         MAX(id) FILTER (WHERE status='anomaly') AS anomaly_id,
         MAX(id) FILTER (WHERE status='normal') AS normal_id,
         (ARRAY_AGG(status ORDER BY id DESC))[1] AS latest_status
    FROM task_business_health
   WHERE task_id=$1 AND kind='check'
   GROUP BY target, check_name
)
SELECT
  COUNT(*) FILTER (WHERE anomaly_id IS NOT NULL
    AND (normal_id IS NULL OR anomaly_id > normal_id)),
  COUNT(*) FILTER (WHERE latest_status='probe_failed'),
  COUNT(*) FILTER (WHERE latest_status='not_assessed')
FROM latest`, taskID).Scan(&out.UnreviewedAnomalies,
		&out.LatestProbeFailed, &out.LatestNotAssessed); err != nil {
		return out, err
	}
	return out, nil
}

// BusinessHealthStatusRank orders rows for a compact planner projection: an
// unreviewed anomaly first, then probe failures, then unassessed rows. It is
// exported for callers that build their own bounded preview.
func BusinessHealthStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case BusinessHealthAnomaly:
		return 3
	case BusinessHealthProbeFail:
		return 2
	case BusinessHealthUnassessed:
		return 1
	default:
		return 0
	}
}

// SortBusinessHealthForOverview is a deterministic newest-first order with the
// status rank as the primary key.
func SortBusinessHealthForOverview(rows []BusinessHealthCheck) {
	sort.Slice(rows, func(i, j int) bool {
		ri, rj := BusinessHealthStatusRank(rows[i].Status), BusinessHealthStatusRank(rows[j].Status)
		if ri != rj {
			return ri > rj
		}
		if !rows[i].CheckedAt.Equal(rows[j].CheckedAt) {
			return rows[i].CheckedAt.After(rows[j].CheckedAt)
		}
		return rows[i].ID > rows[j].ID
	})
}
