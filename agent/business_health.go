package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// BusinessHealthStore is the persisted baseline/check ledger. The agent package
// only needs this subset, so tests can provide a bounded fake without a database.
type BusinessHealthStore interface {
	RecordBusinessHealthBaseline(taskID int64, target, check string, observed map[string]any, latencyMS int64, refs []string) (db.BusinessHealthCheck, error)
	RecordBusinessHealthCheck(taskID int64, target, check string, baseline, observed map[string]any, status, reason string, latencyMS int64, refs []string) (db.BusinessHealthCheck, error)
	LatestBusinessHealthBaseline(taskID int64, target, check string) (*db.BusinessHealthCheck, error)
	ListBusinessHealth(taskID int64, limit int) ([]db.BusinessHealthCheck, error)
	SummarizeBusinessHealth(taskID int64) (db.BusinessHealthSummary, error)
}

// SetBusinessHealthStore wires the low-impact business-health ledger.
func (t *ToolSet) SetBusinessHealthStore(s BusinessHealthStore) { t.businessHealth = s }

var (
	businessHealthStatusPattern  = regexp.MustCompile(`(?m)^HTTP\s+([0-9]{3})\b`)
	businessHealthElapsedPattern = regexp.MustCompile(`(?m)^elapsed_ms:\s*([0-9]+)`)
	businessHealthTruncPattern   = regexp.MustCompile(`\[body truncated: showing [0-9]+ of ([0-9]+) characters\]`)
)

// businessHealthCheck is the model-facing tool. It stays low impact by design:
// only GET/HEAD, one request per call, no credentials or pivot routing, and a
// single anomaly only asks for review.
func (t *ToolSet) businessHealthCheck() actool.CoreTool {
	return writeTool("business_health",
		"记录并复查任务方指定的低影响业务健康信号（只允许 GET/HEAD，单次一个请求）。action=baseline 建立基线；action=check 与当前最新基线比较并把 normal/anomaly/probe_failed/not_assessed 写入任务台账；action=list 只读汇总。异常只表示需要复核，不证明测试动作造成影响。",
		obj(map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"baseline", "check", "list"}, "description": "baseline / check / list"},
			"url":         str("低影响检查 URL；baseline 与 check 必填。只允许 GET/HEAD"),
			"check_name":  str("可选：同一目标下的信号名，默认 default"),
			"method":      map[string]any{"type": "string", "enum": []string{"GET", "HEAD"}, "description": "HTTP 方法，默认 GET；不接受写方法"},
			"headers":     map[string]any{"type": "object", "description": "可选请求头；不用于注入凭据"},
			"timeout_sec": intp("可选：超时秒数"),
			"max_body_change_pct": map[string]any{"type": "integer", "default": 25,
				"description": "check 时允许的正文长度变化百分比，超过记为 anomaly；0 使用默认 25"},
			"max_latency_ratio": map[string]any{"type": "integer", "default": 3,
				"description": "check 时允许的耗时相对基线的倍数，超过且绝对值增加 200ms 记为 anomaly；0 使用默认 3"},
			"limit": intp("list 时返回的最近记录数，默认 20，最多 100"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t == nil || t.businessHealth == nil || t.taskID <= 0 {
				return actool.Errorf("business_health 不可用：缺少任务级业务健康台账"), nil
			}
			var a struct {
				Action           string          `json:"action"`
				URL              string          `json:"url"`
				CheckName        string          `json:"check_name"`
				Method           string          `json:"method"`
				Headers          json.RawMessage `json:"headers"`
				TimeoutSec       int             `json:"timeout_sec"`
				MaxBodyChangePct int             `json:"max_body_change_pct"`
				MaxLatencyRatio  int             `json:"max_latency_ratio"`
				Limit            int             `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("business_health 参数不是合法 JSON：" + err.Error()), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			switch action {
			case "list":
				limit := a.Limit
				if limit <= 0 {
					limit = 20
				}
				rows, err := t.businessHealth.ListBusinessHealth(t.taskID, limit)
				if err != nil {
					return actool.Errorf("读取业务健康台账失败：" + err.Error()), nil
				}
				summary, err := t.businessHealth.SummarizeBusinessHealth(t.taskID)
				if err != nil {
					return actool.Errorf("汇总业务健康台账失败：" + err.Error()), nil
				}
				return jsonResult(map[string]any{"summary": summary, "items": rows})
			case "baseline", "check":
			default:
				return actool.Errorf("business_health action 只能是 baseline、check 或 list"), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = "GET"
			}
			if method != "GET" && method != "HEAD" {
				return actool.Errorf("business_health 只允许 GET 或 HEAD；拒绝执行影响业务状态的请求"), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("business_health " + action + " 需要 url"), nil
			}
			observed, latencyMS, err := t.runBusinessHealthProbe(ctx, a.URL, method, a.Headers, a.TimeoutSec)
			if err != nil {
				if action == "baseline" {
					return actool.Errorf("建立业务健康基线失败，未写入台账：" + err.Error()), nil
				}
				row, storeErr := t.businessHealth.RecordBusinessHealthCheck(t.taskID, a.URL, a.CheckName,
					nil, map[string]any{"error": truncateRunes(err.Error(), 300)}, db.BusinessHealthProbeFail,
					"低影响检查请求失败；这表示检查本身失败，不推断目标退化", 0, nil)
				if storeErr != nil {
					return actool.Errorf("记录检查失败结果时写入台账失败：" + storeErr.Error()), nil
				}
				return jsonResult(map[string]any{
					"status": db.BusinessHealthProbeFail, "record": row,
					"needs_review": false,
					"note":         "探针自身失败，不能据此判断业务异常；确认目标与网络后重试。",
				})
			}
			observedMap := businessHealthObservationMap(observed)
			if action == "baseline" {
				row, err := t.businessHealth.RecordBusinessHealthBaseline(
					t.taskID, a.URL, a.CheckName, observedMap, latencyMS, nil)
				if err != nil {
					return actool.Errorf("写入业务健康基线失败：" + err.Error()), nil
				}
				return jsonResult(map[string]any{
					"status": db.BusinessHealthBaseline, "record": row,
					"note": "基线已保存；在影响较大的动作前后各执行一次 check 并人工复核差异。",
				})
			}
			baseline, err := t.businessHealth.LatestBusinessHealthBaseline(t.taskID, a.URL, a.CheckName)
			if err != nil {
				return actool.Errorf("读取业务健康基线失败：" + err.Error()), nil
			}
			if baseline == nil {
				row, storeErr := t.businessHealth.RecordBusinessHealthCheck(t.taskID, a.URL, a.CheckName,
					nil, observedMap, db.BusinessHealthUnassessed,
					"没有可比较的基线；先执行 action=baseline", latencyMS, nil)
				if storeErr != nil {
					return actool.Errorf("记录未评估结果时写入台账失败：" + storeErr.Error()), nil
				}
				return jsonResult(map[string]any{
					"status": db.BusinessHealthUnassessed, "record": row,
					"needs_review": false,
					"note":         "缺少基线，未判断业务健康；先建立基线。",
				})
			}
			bodyPct, latencyRatio := a.MaxBodyChangePct, a.MaxLatencyRatio
			if bodyPct <= 0 {
				bodyPct = 25
			}
			if latencyRatio <= 0 {
				latencyRatio = 3
			}
			status, reason := classifyBusinessHealth(
				businessHealthObservationFromMap(baseline.Observed), observed, bodyPct, latencyRatio)
			row, err := t.businessHealth.RecordBusinessHealthCheck(t.taskID, a.URL, a.CheckName,
				baseline.Observed, observedMap, status, reason, latencyMS, nil)
			if err != nil {
				return actool.Errorf("写入业务健康复查失败：" + err.Error()), nil
			}
			if status == db.BusinessHealthAnomaly && t.ts != nil {
				label := strings.TrimSpace(a.CheckName)
				if label == "" {
					label = a.URL
				}
				meta, _ := json.Marshal(map[string]any{"record_id": row.ID, "target": a.URL, "check": a.CheckName})
				_, _ = t.ts.AppendActivity(db.Activity{
					Worker: t.worker, Kind: "business_health_anomaly",
					Summary:  "业务健康需要复核：" + label + "；" + reason,
					Metadata: meta,
				})
			}
			out := map[string]any{
				"status": status, "reason": reason, "record": row,
				"needs_review": status == db.BusinessHealthAnomaly,
				"note":         "单次异常只表示需要复核；暂停相关高风险动作并通知操作者，不自动断言因果。",
			}
			if status == db.BusinessHealthNormal {
				out["note"] = "与基线一致；这只说明本次低影响检查未发现差异。"
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) runBusinessHealthProbe(ctx context.Context, rawURL, method string, headers json.RawMessage, timeoutSec int) (db.BusinessHealthObservation, int64, error) {
	payload := map[string]any{
		"url": rawURL, "method": method, "timeout_sec": timeoutSec,
	}
	if len(headers) > 0 {
		payload["headers"] = json.RawMessage(headers)
	}
	raw, _ := json.Marshal(payload)
	started := time.Now()
	res, err := t.httpRequest().Call(ctx, raw, nil)
	elapsed := time.Since(started).Milliseconds()
	text := res.Flatten()
	if err != nil || res.IsError {
		return db.BusinessHealthObservation{}, elapsed, fmt.Errorf("检查请求失败：%s", truncateRunes(text, 300))
	}
	status := 0
	if m := businessHealthStatusPattern.FindStringSubmatch(text); len(m) == 2 {
		fmt.Sscanf(m[1], "%d", &status)
	}
	if status < 100 || status > 599 {
		return db.BusinessHealthObservation{}, elapsed, fmt.Errorf("检查响应缺少有效 HTTP 状态")
	}
	if m := businessHealthElapsedPattern.FindStringSubmatch(text); len(m) == 2 {
		// The HTTP tool reports target-facing elapsed time; prefer it over the
		// tool-call wall clock when present.
		var reported int64
		fmt.Sscanf(m[1], "%d", &reported)
		if reported >= 0 {
			elapsed = reported
		}
	}
	body := ""
	if i := strings.Index(text, "body:\n"); i >= 0 {
		body = text[i+len("body:\n"):]
		if m := businessHealthTruncPattern.FindStringSubmatch(body); len(m) == 2 {
			var total int
			fmt.Sscanf(m[1], "%d", &total)
			body = body[:strings.Index(body, "\n[body truncated")]
			sum := sha256.Sum256([]byte(body))
			return db.BusinessHealthObservation{
				Status: status, BodyBytes: total, BodySHA256: hex.EncodeToString(sum[:]),
				BodyPreview: truncateRunes(strings.TrimSpace(body), 240), LatencyMS: elapsed,
			}, elapsed, nil
		}
	}
	body = strings.TrimSpace(body)
	sum := sha256.Sum256([]byte(body))
	return db.BusinessHealthObservation{
		Status: status, BodyBytes: len([]rune(body)), BodySHA256: hex.EncodeToString(sum[:]),
		BodyPreview: truncateRunes(body, 240), LatencyMS: elapsed,
	}, elapsed, nil
}

// classifyBusinessHealth compares one observation with its baseline. A status
// change, a large body-length change, or a large latency increase is an anomaly
// that needs review. The function deliberately reports no causal attribution.
func classifyBusinessHealth(baseline, current db.BusinessHealthObservation, maxBodyPct, maxLatencyRatio int) (string, string) {
	if current.Error != "" {
		return db.BusinessHealthProbeFail, "低影响检查请求失败；检查本身失败，不推断目标退化"
	}
	if baseline.Status < 100 || baseline.Status > 599 {
		return db.BusinessHealthUnassessed, "基线缺少有效 HTTP 状态，无法比较"
	}
	if maxBodyPct <= 0 {
		maxBodyPct = 25
	}
	if maxLatencyRatio <= 0 {
		maxLatencyRatio = 3
	}
	var reasons []string
	if current.Status != baseline.Status {
		reasons = append(reasons, fmt.Sprintf("状态码由 %d 变为 %d", baseline.Status, current.Status))
	}
	if baseline.BodyBytes > 0 {
		delta := current.BodyBytes - baseline.BodyBytes
		if delta < 0 {
			delta = -delta
		}
		if delta*100 > baseline.BodyBytes*maxBodyPct {
			reasons = append(reasons, fmt.Sprintf("正文长度由 %d 字符变为 %d 字符", baseline.BodyBytes, current.BodyBytes))
		}
	}
	if baseline.LatencyMS > 0 && current.LatencyMS > 0 {
		delta := current.LatencyMS - baseline.LatencyMS
		if delta >= 200 && current.LatencyMS > baseline.LatencyMS*int64(maxLatencyRatio) {
			reasons = append(reasons, fmt.Sprintf("响应耗时由 %dms 变为 %dms", baseline.LatencyMS, current.LatencyMS))
		}
	}
	if len(reasons) == 0 {
		return db.BusinessHealthNormal, "与基线一致"
	}
	return db.BusinessHealthAnomaly, strings.Join(reasons, "；") + "；单次异常需要复核，不证明测试动作造成影响"
}

func businessHealthObservationMap(obs db.BusinessHealthObservation) map[string]any {
	out := map[string]any{"status": obs.Status}
	if obs.BodyBytes > 0 {
		out["body_bytes"] = obs.BodyBytes
	}
	if obs.BodySHA256 != "" {
		out["body_sha256"] = obs.BodySHA256
	}
	if obs.BodyPreview != "" {
		out["body_preview"] = obs.BodyPreview
	}
	if obs.LatencyMS > 0 {
		out["latency_ms"] = obs.LatencyMS
	}
	if obs.Error != "" {
		out["error"] = obs.Error
	}
	return out
}

func businessHealthObservationFromMap(raw map[string]any) db.BusinessHealthObservation {
	if raw == nil {
		return db.BusinessHealthObservation{}
	}
	toInt := func(value any) int {
		switch v := value.(type) {
		case float64:
			return int(v)
		case int:
			return v
		case json.Number:
			n, _ := v.Int64()
			return int(n)
		}
		return 0
	}
	obs := db.BusinessHealthObservation{
		Status:      toInt(raw["status"]),
		BodyBytes:   toInt(raw["body_bytes"]),
		BodySHA256:  businessHealthStringValue(raw["body_sha256"]),
		BodyPreview: businessHealthStringValue(raw["body_preview"]),
		LatencyMS:   int64(toInt(raw["latency_ms"])),
		Error:       businessHealthStringValue(raw["error"]),
	}
	return obs
}

// businessHealthOverview is the bounded planner projection. It reports counts
// and the newest signals, never the stored body previews: target text is
// untrusted and does not belong in a fixed strategic index.
func (t *ToolSet) businessHealthOverview(limit int) map[string]any {
	if t == nil || t.businessHealth == nil || t.taskID <= 0 {
		return nil
	}
	summary, err := t.businessHealth.SummarizeBusinessHealth(t.taskID)
	if err != nil {
		return map[string]any{"query_failed": true, "reason": truncateRunes(err.Error(), 200)}
	}
	if summary.Total == 0 {
		return nil
	}
	if limit <= 0 || limit > 10 {
		limit = 10
	}
	rows, err := t.businessHealth.ListBusinessHealth(t.taskID, limit)
	if err != nil {
		return map[string]any{"summary": summary, "query_failed": true, "reason": truncateRunes(err.Error(), 200)}
	}
	db.SortBusinessHealthForOverview(rows)
	if len(rows) > limit {
		rows = rows[:limit]
	}
	recent := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"target": row.Target, "check_name": row.CheckName, "kind": row.Kind,
			"status": row.Status, "checked_at": row.CheckedAt.UTC().Format(time.RFC3339),
		}
		if row.Reason != "" {
			item["reason"] = row.Reason
		}
		recent = append(recent, item)
	}
	return map[string]any{"summary": summary, "recent": recent}
}

func businessHealthStringValue(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}
