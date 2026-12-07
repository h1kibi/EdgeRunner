package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/Autumn-27/artex/internal/egress"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// wafCheck is the explicit worker-side WAF preflight. It sends at most two
// low-risk GET requests through the task's existing proxy, cookie session and
// egress path, or delegates to a locally installed wafw00f. It never sends an
// attack payload, follows a redirect, or changes Host/SNI.
func (t *ToolSet) wafCheck() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "waf_check",
		Description: "对任务已授权的 HTTP(S) 目标做一次低风险 WAF 预检：优先调用本机 wafw00f，缺失时用响应头、状态码与挑战页特征判断。" +
			"只发送最多两次普通 GET，不跟随跳转、不修改 Host/SNI、不发送攻击 payload。普通 403 不会仅凭一次响应断言 WAF。" +
			"结果写入 task_service_defenses，并返回 waf_state/block_state/confidence/evidence_ref/note。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":     map[string]any{"type": "string", "description": "任务已授权的 http:// 或 https:// 目标地址"},
				"session": map[string]any{"type": "string", "default": "default", "description": "复用现有 Cookie 会话名；none 表示不持久化"},
			},
			"required": []any{"url"},
		},
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var input struct {
				URL     string `json:"url"`
				Session string `json:"session"`
			}
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("waf_check 入参不是合法 JSON：" + err.Error()), nil
			}
			target, err := parseHTTPURL(input.URL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.defenses == nil || t.taskID <= 0 {
				return actool.Errorf("waf_check 仅在任务 worker 中可用"), nil
			}
			cfg := t.resolvedHTTPConfig(ctx)
			if cfg.TaskID <= 0 {
				return actool.Errorf("waf_check 缺少任务上下文"), nil
			}
			if err := checkWAFTargetEgress(cfg, target); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			record, note := t.defenses.Preflight(ctx, cfg, target, sanitizeSession(input.Session), "", true)
			if record == nil {
				return actool.Errorf("waf_check 未能取得防护状态"), nil
			}
			out := map[string]any{
				"target":       record.Target,
				"waf_state":    record.WAFState,
				"block_state":  record.BlockState,
				"confidence":   record.Confidence,
				"evidence_ref": record.EvidenceRef,
				"note":         note,
				"first_seen":   record.FirstSeen,
				"last_seen":    record.LastSeen,
			}
			if len(record.Details) > 0 {
				out["details"] = json.RawMessage(record.Details)
			}
			return jsonResult(out)
		},
	})
}

// checkWAFTargetEgress applies the same task authorization gate as the socket
// tools when a task guard is present. The recording proxy applies it again for
// proxied traffic; the explicit check covers direct tool sets.
func checkWAFTargetEgress(cfg HTTPRequestConfig, target *url.URL) error {
	if cfg.Egress == nil || target == nil {
		return nil
	}
	port := 0
	if raw := target.Port(); raw != "" {
		port, _ = strconv.Atoi(raw)
	}
	if port == 0 {
		if target.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	decision := cfg.Egress.Check(egress.CheckRequest{
		Mode: egress.ModeDirect, TaskID: cfg.TaskID, Host: target.Hostname(),
		Port: port, RawURL: target.String(),
		AutoPivotScope: cfg.AutoPivotScope, PivotCloudMetadata: cfg.PivotCloudMetadata,
	})
	if !decision.Allowed {
		return fmt.Errorf("waf_check 目标未通过出站检查：%s", decision.Reason)
	}
	return nil
}
