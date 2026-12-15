package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	cyberMapQueryToolName        = "cybermap_query"
	cyberMapHostProfileToolName  = "cybermap_host_profile"
	cyberMapStatsToolName        = "cybermap_stats"
	cyberMapAccountToolName      = "cybermap_account"
	cyberMapCatalogToolName      = "cybermap_catalog"
	cyberMapExportToolName       = "cybermap_export"
	cyberMapExportStatusToolName = "cybermap_export_status"
	cyberMapAgentRunToolName     = "cybermap_agent_run"
)

func cyberMapAgentToolDefaultAgents(name string) []string {
	if name == cyberMapAgentRunToolName {
		return []string{cyberMapAgentKey, "planner", "mainagent"}
	}
	return []string{cyberMapAgentKey}
}

func cyberMapReadOnlyTool() func(json.RawMessage) bool {
	return func(json.RawMessage) bool { return true }
}

func cyberMapAllowedTool() func(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
}

func cyberMapEngineParam() map[string]any {
	return map[string]any{
		"type":        "string",
		"enum":        []string{"fofa", "shodan", "hunter", "daydaymap", "censys"},
		"description": "CyberMap 引擎：fofa、shodan、hunter、daydaymap 或 censys",
	}
}

func cyberMapFieldsParam(desc string) map[string]any {
	return map[string]any{
		"type":        "array",
		"description": desc,
		"items":       map[string]any{"type": "string"},
	}
}

func (s *Server) cyberMapAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolCyberMapQuery(),
		s.toolCyberMapHostProfile(),
		s.toolCyberMapStats(),
		s.toolCyberMapAccount(),
		s.toolCyberMapCatalog(),
		s.toolCyberMapExport(),
		s.toolCyberMapExportStatus(),
		s.toolCyberMapAgentRun(),
	}
}

func (s *Server) toolCyberMapQuery() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: cyberMapQueryToolName,
		Description: "调用 CyberMap 查询指定引擎的被动空间测绘数据（FOFA、Shodan、Hunter、DayDayMap、Censys）。" +
			"返回 records、fields、total、next_cursor、consumed、metadata 等原始结果；不执行主动扫描，" +
			"不写入任务资产、候选或漏洞。FOFA 可用 cursor 调下一页，其他引擎用 page。Censys 只能按 IP 查询。",
		Schema: objSchema(map[string]any{
			"engine": cyberMapEngineParam(),
			"query":  strParam("必填：查询语句，例如 FOFA 的 domain=\"example.com\"、Shodan 的 product:nginx country:CN；Censys 仅支持 IP（ip=\"1.2.3.4\"）"),
			"fields": cyberMapFieldsParam("可选：返回字段列表；留空使用该引擎的默认字段集"),
			"size": map[string]any{
				"type":        "integer",
				"description": "可选：本页返回条数，默认 20，最大 100",
				"default":     20,
			},
			"page": map[string]any{
				"type":        "integer",
				"description": "可选：页码，默认 1；FOFA 翻页请优先使用 next_cursor/cursor",
				"default":     1,
			},
			"cursor": strParam("可选：FOFA 下一页游标；把上次返回的 next_cursor 原样传入"),
			"full": map[string]any{
				"type":        "boolean",
				"description": "可选：是否请求完整字段值，默认 false",
				"default":     false,
			},
		}, "engine", "query"),
		ReadOnly:    cyberMapReadOnlyTool(),
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Engine string   `json:"engine"`
				Query  string   `json:"query"`
				Fields []string `json:"fields"`
				Size   int      `json:"size"`
				Page   int      `json:"page"`
				Cursor string   `json:"cursor"`
				Full   bool     `json:"full"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			engine, err := normalizeCyberMapEngine(args.Engine)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			page, err := s.cyberMapSearchRaw(ctx, engine, cyberMapRawSearchRequest{
				Query: args.Query, Fields: args.Fields, Size: args.Size, Page: args.Page, Cursor: args.Cursor, Full: args.Full,
			})
			if err != nil {
				return actool.Errorf("CyberMap 查询失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			return jsonResult(map[string]any{
				"engine":       engine,
				"query":        page.Query,
				"fields":       page.Fields,
				"total":        page.Total,
				"page":         page.Page,
				"next_cursor":  page.NextCursor,
				"consumed":     page.Consumed,
				"result_count": len(page.Records),
				"records":      page.Records,
				"metadata":     page.Metadata,
				"note":         "以上为 CyberMap 返回的被动观测记录，不代表资产归属、授权或漏洞结论。",
			})
		},
	})
}

func (s *Server) toolCyberMapHostProfile() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        cyberMapHostProfileToolName,
		Description: "调用 CyberMap 获取单个主机（IP 或域名）的画像：服务、端口、HTTP/TLS、证书、Whois/ASN/DNS 等；不同引擎支持程度不同，部分引擎会消耗额度。",
		Schema: objSchema(map[string]any{
			"engine": cyberMapEngineParam(),
			"host":   strParam("必填：IP 地址或域名"),
			"detail": map[string]any{
				"type":        "boolean",
				"description": "可选：是否请求详细画像，默认 true",
				"default":     true,
			},
		}, "engine", "host"),
		ReadOnly:    cyberMapReadOnlyTool(),
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Engine string `json:"engine"`
				Host   string `json:"host"`
				Detail *bool  `json:"detail"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			engine, err := normalizeCyberMapEngine(args.Engine)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			detail := true
			if args.Detail != nil {
				detail = *args.Detail
			}
			raw, err := s.cyberMapHostProfileRaw(ctx, engine, args.Host, detail)
			if err != nil {
				return actool.Errorf("CyberMap 主机画像失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			return jsonResult(map[string]any{
				"engine": engine, "host": args.Host, "detail": detail, "profile": raw,
			})
		},
	})
}

func (s *Server) toolCyberMapStats() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        cyberMapStatsToolName,
		Description: "调用 CyberMap 统计聚合接口，按维度统计资产分布。仅 FOFA 和 Shodan 支持；Hunter、DayDayMap、Censys 明确不支持统计。Shodan 统计不消耗 query credits。",
		Schema: objSchema(map[string]any{
			"engine": map[string]any{
				"type":        "string",
				"enum":        []string{"fofa", "shodan"},
				"description": "统计引擎：fofa 或 shodan",
			},
			"query":  strParam("必填：查询语句"),
			"fields": cyberMapFieldsParam("必填：统计维度字段，例如 country、port、org、asn、os、product"),
			"size": map[string]any{
				"type":        "integer",
				"description": "可选：Top N 数量，默认 5，最大 50",
				"default":     5,
			},
		}, "engine", "query", "fields"),
		ReadOnly:    cyberMapReadOnlyTool(),
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Engine string   `json:"engine"`
				Query  string   `json:"query"`
				Fields []string `json:"fields"`
				Size   int      `json:"size"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			raw, err := s.cyberMapStatsRaw(ctx, args.Engine, args.Query, args.Fields, args.Size)
			if err != nil {
				return actool.Errorf("CyberMap 统计失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			return jsonResult(map[string]any{"engine": strings.ToLower(strings.TrimSpace(args.Engine)), "result": raw})
		},
	})
}

func (s *Server) toolCyberMapAccount() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        cyberMapAccountToolName,
		Description: "读取 CyberMap 各引擎账号能力与额度状态（FOFA、Shodan、Hunter、DayDayMap、Censys）。不传 engine 时并发查询全部引擎；账号接口本身不消耗查询额度（以各引擎实际规则为准）。",
		Schema: objSchema(map[string]any{
			"engine": map[string]any{
				"type":        "string",
				"enum":        []string{"fofa", "shodan", "hunter", "daydaymap", "censys", "all"},
				"description": "可选：查询单个引擎；留空或 all 查询全部引擎",
			},
		}),
		ReadOnly:    cyberMapReadOnlyTool(),
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Engine string `json:"engine"`
			}
			if len(in) > 0 {
				if err := json.Unmarshal(in, &args); err != nil {
					return actool.Errorf("参数格式错误：" + err.Error()), nil
				}
			}
			engine := strings.ToLower(strings.TrimSpace(args.Engine))
			if engine == "" || engine == "all" {
				accounts, errs := s.cyberMapAccountsRaw(ctx)
				return jsonResult(map[string]any{"accounts": accounts, "errors": errs})
			}
			raw, err := s.cyberMapAccountRaw(ctx, engine)
			if err != nil {
				return actool.Errorf("CyberMap 账号查询失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			return jsonResult(map[string]any{"engine": engine, "account": raw})
		},
	})
}

func (s *Server) toolCyberMapCatalog() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        cyberMapCatalogToolName,
		Description: "读取 CyberMap 的字段目录、查询语法或规则库：kind=fields 返回字段与会员能力；kind=syntax 返回各引擎查询语法；kind=rules 返回内置产品/应用指纹规则（可用 keyword 过滤）。不消耗查询额度。",
		Schema: objSchema(map[string]any{
			"kind": map[string]any{
				"type":        "string",
				"enum":        []string{"fields", "syntax", "rules"},
				"description": "可选：fields、syntax 或 rules，默认 fields",
				"default":     "fields",
			},
			"keyword": strParam("可选：仅 rules 使用，按产品/OA/VPN/中间件名称关键词搜索规则"),
		}),
		ReadOnly:    cyberMapReadOnlyTool(),
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Kind    string `json:"kind"`
				Keyword string `json:"keyword"`
			}
			if len(in) > 0 {
				if err := json.Unmarshal(in, &args); err != nil {
					return actool.Errorf("参数格式错误：" + err.Error()), nil
				}
			}
			raw, err := s.cyberMapCatalogRaw(ctx, args.Kind, args.Keyword)
			if err != nil {
				return actool.Errorf("CyberMap 目录查询失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			return jsonResult(map[string]any{"kind": strings.ToLower(strings.TrimSpace(args.Kind)), "result": raw})
		},
	})
}

func (s *Server) toolCyberMapExport() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        cyberMapExportToolName,
		Description: "提交一个 CyberMap 后台导出任务，把指定引擎查询结果导出为 JSONL、CSV 或 XLSX 资产列表。导出由 CyberMap 异步执行；返回 job_id，可在空间测绘页「导出记录」下载，或用 cybermap_export_status 查询完成状态。",
		Schema: objSchema(map[string]any{
			"engine": cyberMapEngineParam(),
			"query":  strParam("必填：查询语句"),
			"fields": cyberMapFieldsParam("可选：导出字段列表；留空使用引擎默认字段"),
			"format": map[string]any{
				"type":        "string",
				"enum":        []string{"jsonl", "csv", "xlsx"},
				"description": "导出格式，默认 csv",
				"default":     "csv",
			},
			"filename": strParam("可选：导出文件名（不含路径）；留空自动生成"),
			"size": map[string]any{
				"type":        "integer",
				"description": "可选：每页抓取数量，默认 100，最大 1000",
				"default":     100,
			},
			"full": map[string]any{
				"type":        "boolean",
				"description": "可选：是否请求完整字段值，默认 false",
				"default":     false,
			},
			"max_records": map[string]any{
				"type":        "integer",
				"description": "可选：最大导出记录数，默认 1000，最大 100000",
				"default":     1000,
			},
			"max_pages": map[string]any{
				"type":        "integer",
				"description": "可选：最大抓取页数，默认 10，最大 100",
				"default":     10,
			},
			"cost_budget": map[string]any{
				"type":        "integer",
				"description": "可选：本次导出允许消耗的最大额度预算（由 CyberMap/引擎解释）",
			},
		}, "engine", "query"),
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Engine     string   `json:"engine"`
				Query      string   `json:"query"`
				Fields     []string `json:"fields"`
				Format     string   `json:"format"`
				Filename   string   `json:"filename"`
				Size       int      `json:"size"`
				Full       bool     `json:"full"`
				MaxRecords int      `json:"max_records"`
				MaxPages   int      `json:"max_pages"`
				CostBudget *int     `json:"cost_budget"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			info, err := s.cyberMapCreateExport(ctx, args.Engine, args.Format, args.Filename, cyberMapRawSearchRequest{
				Query: args.Query, Fields: args.Fields, Size: args.Size, Full: args.Full,
				MaxRecords: args.MaxRecords, MaxPages: args.MaxPages, CostBudget: args.CostBudget,
			})
			if err != nil {
				return actool.Errorf("CyberMap 导出提交失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			engine, _ := normalizeCyberMapEngine(args.Engine)
			format := strings.ToLower(strings.TrimSpace(args.Format))
			if format == "" {
				format = "csv"
			}
			return jsonResult(map[string]any{
				"job_id":       info.JobID,
				"status":       info.Status,
				"engine":       engine,
				"format":       format,
				"query":        strings.TrimSpace(args.Query),
				"filename":     info.Filename,
				"download_url": "/api/cybermap/exports/" + info.JobID + "/artifact",
				"note":         "导出任务已在 CyberMap 后台执行；完成后可在空间测绘页「导出记录」下载，或用 cybermap_export_status 查询状态。",
			})
		},
	})
}

func (s *Server) toolCyberMapExportStatus() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        cyberMapExportStatusToolName,
		Description: "查询 CyberMap 导出任务状态并刷新本地导出记录。完成后返回 asset 下载路径；导出列表也可在空间测绘页的人工界面查看。",
		Schema: objSchema(map[string]any{
			"job_id": strParam("必填：cybermap_export 返回的 job_id"),
		}, "job_id"),
		ReadOnly:    cyberMapReadOnlyTool(),
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库不可用，无法查询导出任务"), nil
			}
			id, err := validCyberMapJobID(args.JobID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			row, err := s.m.pg.GetCyberMapExport(id)
			if err != nil {
				return actool.Errorf("读取导出任务失败：" + err.Error()), nil
			}
			if row == nil {
				return actool.Errorf("未找到导出任务：" + id), nil
			}
			refreshErr := s.cyberMapRefreshExport(ctx, row)
			out := map[string]any{
				"job_id":       row.JobID,
				"status":       row.Status,
				"engine":       row.Engine,
				"format":       row.Format,
				"filename":     row.Filename,
				"record_count": row.RecordCount,
				"error":        row.Error,
			}
			if refreshErr != nil {
				out["refresh_error"] = cyberMapSanitize(refreshErr.Error(), s.cyberMapToken())
			}
			if row.Status == "completed" {
				out["download_url"] = "/api/cybermap/exports/" + row.JobID + "/artifact"
			}
			return jsonResult(out)
		},
	})
}

func (s *Server) toolCyberMapAgentRun() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: cyberMapAgentRunToolName,
		Description: "调用 CyberMap 自带的 AI 侦察规划（/v1/agent/runs），按自然语言意图自动规划并执行多引擎或单引擎被动检索，" +
			"返回 job_id 和 AgentRun 结果（含查询、资产、网站候选与证据等级）。支持 engine=all 合并多引擎；不是漏洞结论，也不执行主动扫描。",
		Schema: objSchema(map[string]any{
			"intent": strParam("必填：自然语言测绘意图，例如「收集 example.com 的对外资产」"),
			"engine": map[string]any{
				"type":        "string",
				"enum":        []string{"fofa", "shodan", "hunter", "daydaymap", "censys", "all"},
				"description": "可选：引擎范围，默认 fofa；all 表示多引擎各自规划后合并（不含 Censys 免费套餐列表检索）",
				"default":     "fofa",
			},
			"max_records": map[string]any{
				"type":        "integer",
				"description": "可选：最大记录数，默认 1000，最大 10000",
				"default":     1000,
			},
			"max_pages": map[string]any{
				"type":        "integer",
				"description": "可选：最大页数，默认 10，最大 100",
				"default":     10,
			},
			"min_evidence": map[string]any{
				"type":        "string",
				"enum":        []string{"recall", "hypothesis", "balanced", "precision"},
				"description": "可选：证据过滤档位；all 合并时用于过滤弱证据结果",
			},
		}, "intent"),
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: cyberMapAllowedTool(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Intent      string `json:"intent"`
				Engine      string `json:"engine"`
				MaxRecords  int    `json:"max_records"`
				MaxPages    int    `json:"max_pages"`
				MinEvidence string `json:"min_evidence"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			intent := strings.TrimSpace(args.Intent)
			if intent == "" {
				return actool.Errorf("intent 不能为空"), nil
			}
			if len(intent) > cyberMapMaxQueryBytes {
				return actool.Errorf("intent 不能超过 4096 字节"), nil
			}
			engine := strings.ToLower(strings.TrimSpace(args.Engine))
			if engine == "" {
				engine = "fofa"
			}
			if engine != "all" && !validCyberMapEngine(engine) {
				return actool.Errorf("engine 必须是 fofa、shodan、hunter、daydaymap、censys 或 all"), nil
			}
			if args.MaxRecords <= 0 {
				args.MaxRecords = 1000
			}
			if args.MaxRecords > 10000 {
				args.MaxRecords = 10000
			}
			if args.MaxPages <= 0 {
				args.MaxPages = 10
			}
			if args.MaxPages > 100 {
				args.MaxPages = 100
			}
			payload := map[string]any{
				"intent":      intent,
				"engine":      engine,
				"max_records": args.MaxRecords,
				"max_pages":   args.MaxPages,
			}
			if args.MinEvidence != "" {
				payload["min_evidence"] = args.MinEvidence
			}
			raw, err := s.cyberMapAgentRunRaw(ctx, payload)
			if err != nil {
				return actool.Errorf("CyberMap AI 侦察失败：" + cyberMapSanitize(err.Error(), s.cyberMapToken())), nil
			}
			return jsonResult(map[string]any{
				"engine": engine,
				"result": raw,
				"note":   "CyberMap AgentRun 是外部 AI 规划结果，仅作测绘线索，不代表资产归属或漏洞结论。",
			})
		},
	})
}
