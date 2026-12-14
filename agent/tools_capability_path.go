package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// capabilityPath is the on-demand access-path query for planner and worker.
// It reports held/required/closed capabilities with their transport state and
// precondition readiness, plus inferred candidate relations. A closed local
// transport does not revoke the target-side capability; an unverified
// candidate is never presented as an executable path.
func (t *ToolSet) capabilityPath() actool.CoreTool {
	return readTool("capability_path",
		"按主体或能力查询当前访问路径：held/required/closed 能力、last_verified_at 新鲜度、来源通道与本地传输状态、前置条件逐条判定（satisfied/unmet/unknown/conflict/expired/transport_closed）及候选关系。readiness 为 ready 表示记录的条件均已满足；transport_closed 只表示本地会话已关闭，能力本身仍为 held；degraded 或缺少台账行表示当前可达性未知。candidates 是名称或地址匹配的推断关系，不能当作可执行路径。可选 subject、capability 精确过滤，limit 默认 20、最大 100。",
		obj(map[string]any{
			"subject":            str("按能力主体精确过滤：主机、服务、用户或身份；空表示全部"),
			"capability":         str("按能力标识精确过滤，如 ssh_shell；空表示全部"),
			"limit":              intp("每类列表返回上限，默认 20，最大 100"),
			"include_candidates": boolp("是否返回推断的候选关系，默认 true"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ledgers == nil || t.taskID <= 0 {
				return actool.Errorf("capability_path 需要任务上下文和台账存储；当前运行未配置"), nil
			}
			var a struct {
				Subject           string `json:"subject"`
				Capability        string `json:"capability"`
				Limit             int    `json:"limit"`
				IncludeCandidates *bool  `json:"include_candidates"`
			}
			if len(in) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("capability_path 参数不是合法 JSON：" + err.Error()), nil
				}
			}
			includeCandidates := true
			if a.IncludeCandidates != nil {
				includeCandidates = *a.IncludeCandidates
			}
			view, err := t.ledgers.CapabilityPath(t.taskID, a.Subject, a.Capability, ledgerListLimit(a.Limit, 20), includeCandidates)
			if err != nil {
				return actool.Errorf("查询访问路径失败：" + err.Error()), nil
			}
			return jsonResult(view)
		})
}
