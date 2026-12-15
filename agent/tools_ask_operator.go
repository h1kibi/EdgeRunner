package agent

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// askOperator is the minimal human hand-off tool: it records one need_human
// fact and lets the engine park the current worker intent as paused. The
// operator can then answer through the existing human-message path, which
// resumes the same intent; no second task or parallel queue is created.
func (t *ToolSet) askOperator() actool.CoreTool {
	return writeTool("ask_operator",
		"遇到只有操作者才能处理的卡点时向操作者提问并暂停本次运行（图形验证码、短信/扫码 MFA、SSO 登录态、需要人工接管浏览器或提供 Cookie、需要人工审批的高风险动作等）。"+
			"调用后应直接结束本轮，不要继续重试或伪造成功；操作者回复后平台会恢复本意图。问题写清卡在哪个步骤、需要操作者提供什么。",
		obj(map[string]any{
			"question":      str("要问操作者的问题（必填，简洁说明需要人做什么）"),
			"detail":        str("可选：卡点上下文、已尝试的动作、所在 URL/步骤与期望回复"),
			"evidence_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：已有证据引用（如 artifact: 截图/输出、traffic:<id>），不要填凭据明文"},
			"target_host":   str("可选：卡点涉及的目标主机（仅作上下文）"),
		}, "question"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("ask_operator 需要任务上下文；当前运行未配置"), nil
			}
			var args struct {
				Question     string   `json:"question"`
				Detail       string   `json:"detail"`
				EvidenceRefs []string `json:"evidence_refs"`
				TargetHost   string   `json:"target_host"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("ask_operator 参数不是合法 JSON：" + err.Error()), nil
			}
			question := strings.TrimSpace(args.Question)
			if question == "" {
				return actool.Errorf("question 必填，请写清需要操作者处理的卡点"), nil
			}
			if utf8.RuneCountInString(question) > 600 {
				return actool.Errorf("question 不能超过 600 个字符；详细上下文请放到 detail"), nil
			}
			detail := strings.TrimSpace(args.Detail)
			if utf8.RuneCountInString(detail) > 8000 {
				return actool.Errorf("detail 不能超过 8000 个字符"), nil
			}
			refs := make([]string, 0, len(args.EvidenceRefs))
			for _, ref := range args.EvidenceRefs {
				if ref = strings.TrimSpace(ref); ref != "" {
					refs = append(refs, ref)
				}
			}
			id, _, err := t.recordOneFact(ctx, factItem{
				Summary:      question,
				FactType:     db.FactTypeObservation,
				Detail:       detail,
				EvidenceRefs: refs,
				TargetHost:   strings.TrimSpace(args.TargetHost),
				Confidence:   "observed",
				NeedHuman:    true,
				System:       true,
			}, 0)
			if err != nil {
				return actool.Errorf("请求操作者失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"asked": true, "fact_id": id, "need_human": true,
				"note": "已向操作者提问并标记本次运行等待人工回复；不要继续硬撞或伪造成功，结束本轮即可，操作者回复后平台会恢复本意图。",
			})
		})
}
