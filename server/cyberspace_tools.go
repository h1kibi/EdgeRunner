package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const cyberMapSearchToolName = "cybermap_search"

func (s *Server) cyberMapTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolCyberMapSearch()}
}

// cybermap_search 是面向 Planner/MainAgent 的原生薄工具：复用 HTTP 搜索同一套
// CyberMap 调用、任务范围判定和候选准入，只写候选列表与查询审计。
func (s *Server) toolCyberMapSearch() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: cyberMapSearchToolName,
		Description: "被动空间测绘搜索：调用已配置的 CyberMap 服务查询 FOFA、Shodan、Hunter、DayDayMap 或 Censys，" +
			"按任务范围规则将结果写入候选列表。只做被动查询，不扫描或主动探测目标，不写入资产、不创建意图或漏洞、" +
			"不自动批准候选；候选不会自动加入任务范围或授权。",
		Schema: objSchema(map[string]any{
			"provider": strParam("空间测绘引擎，必填：fofa、shodan、hunter、daydaymap 或 censys"),
			"query":    strParam("可选：查询语句；留空时按当前任务范围生成默认查询（Censys 仅支持 IP 查询）"),
			"page": map[string]any{
				"type":        "integer",
				"description": "可选：页码，默认 1，最大 1000",
				"default":     1,
			},
			"page_size": map[string]any{
				"type":        "integer",
				"description": "可选：每页数量，默认 20，最大 100",
				"default":     20,
			},
		}, "provider"),
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库不可用，无法执行 CyberMap 搜索"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("缺少当前任务上下文，无法执行 CyberMap 搜索"), nil
			}
			var args struct {
				Provider string `json:"provider"`
				Query    string `json:"query"`
				Page     int    `json:"page"`
				PageSize int    `json:"page_size"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			provider := strings.ToLower(strings.TrimSpace(args.Provider))
			if provider == "" {
				return actool.Errorf("provider 为必填，必须是 fofa、shodan、hunter、daydaymap 或 censys"), nil
			}
			outcome, err := s.executeCyberspaceSearch(ctx, s.m.pg, ri.TaskID, cyberspaceSearchRequest{
				Provider: provider,
				Query:    args.Query,
				Page:     args.Page,
				PageSize: args.PageSize,
			})
			if err != nil {
				return actool.Errorf("CyberMap 搜索失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			const summaryLimit = 10
			candidates := make([]map[string]any, 0, min(len(outcome.Candidates), summaryLimit))
			for i, candidate := range outcome.Candidates {
				if i >= summaryLimit {
					break
				}
				candidates = append(candidates, map[string]any{
					"id":              candidate.ID,
					"source":          candidate.Source,
					"target":          candidate.Target,
					"kind":            candidate.Kind,
					"ip":              candidate.IP,
					"port":            candidate.Port,
					"service":         candidate.Service,
					"status":          candidate.Status,
					"reason":          candidate.Reason,
					"query_id":        candidate.QueryID,
					"provider_job_id": candidate.ProviderJobID,
				})
			}
			return jsonResult(map[string]any{
				"provider":            outcome.Provider,
				"query":               outcome.Query,
				"query_id":            outcome.QueryID,
				"provider_job_id":     outcome.Source.ProviderJobID,
				"provider_request_id": outcome.Source.ProviderRequestID,
				"fetched":             outcome.Fetched,
				"saved":               len(outcome.Candidates),
				"auto_accepted":       outcome.AutoAccepted,
				"pending":             outcome.Pending,
				"candidates":          candidates,
				"usage":               cyberspaceUsage(s.m.pg, ri.TaskID),
				"note":                "候选仅写入候选列表，不会自动加入任务范围或授权，也不会创建资产、意图或漏洞",
			})
		},
	})
}
