package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ApplicationModelStore persists task-owned business application models.
type ApplicationModelStore interface {
	UpsertApplicationModel(in db.ApplicationModelInput) (db.ApplicationModel, error)
	ListApplicationModels(taskID int64, limit int) ([]db.ApplicationModel, error)
	GetApplicationModel(taskID int64, name string) (*db.ApplicationModel, error)
}

// SetApplicationModelStore wires the task business-model store.
func (t *ToolSet) SetApplicationModelStore(s ApplicationModelStore) { t.models = s }

func applicationModelCounts(model db.ApplicationModel) map[string]int {
	return map[string]int{
		"roles": len(model.Roles), "tenants": len(model.Tenants), "objects": len(model.Objects),
		"states": len(model.States), "invariants": len(model.Invariants), "endpoints": len(model.Endpoints),
	}
}

func applicationModelSummary(model db.ApplicationModel) map[string]any {
	return map[string]any{
		"id": model.ID, "name": model.Name, "platform": model.Platform,
		"source": model.Source, "provenance": model.Provenance,
		"counts":     applicationModelCounts(model),
		"updated_at": model.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

func (t *ToolSet) applicationModelSet() actool.CoreTool {
	return writeTool("application_model_set",
		"登记或更新业务应用模型：角色、租户、业务对象、状态机、不变量与入口。用于生成 BOLA/BFLA/状态机/竞态测试假设；credential_id 只存引用，禁止写明文。",
		obj(map[string]any{
			"name":     str("模型名称，任务内唯一"),
			"platform": str("平台/应用类型，可选"),
			"roles": map[string]any{"type": "array", "items": obj(map[string]any{
				"name": str("角色名"), "description": str("角色说明"), "credential_id": idp("关联的任务凭据 id（可选）"),
			}, "name"), "description": "角色列表"},
			"tenants": map[string]any{"type": "array", "items": obj(map[string]any{
				"name": str("租户名"), "description": str("租户说明"), "object_scope": str("对象隔离范围说明"),
			}, "name"), "description": "租户列表"},
			"objects": map[string]any{"type": "array", "items": obj(map[string]any{
				"name": str("对象名"), "id_field": str("对象 id 字段"), "owner_field": str("归属人字段"), "tenant_field": str("租户字段"),
			}, "name"), "description": "业务对象列表"},
			"states": map[string]any{"type": "array", "items": obj(map[string]any{
				"name": str("状态名"),
				"transitions": map[string]any{"type": "array", "items": obj(map[string]any{
					"from": str("起始状态"), "to": str("目标状态"), "action": str("动作"),
				}, "from", "to"), "description": "合法状态迁移"},
			}, "name"), "description": "状态机列表"},
			"invariants": map[string]any{"type": "array", "items": obj(map[string]any{
				"name": str("不变量名"), "description": str("不变量说明"), "check": str("检查方式/表达式说明"),
			}, "name"), "description": "业务不变量"},
			"endpoints": map[string]any{"type": "array", "items": obj(map[string]any{
				"method": str("HTTP 方法"), "path": str("接口路径"), "auth": str("认证方式"),
				"object": str("关联对象名"), "role": str("需要的角色"), "tenant": str("关联租户"),
			}, "path"), "description": "入口列表"},
			"provenance": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
				"description": "按段标注来源（可选）：roles/tenants/objects/states/invariants/endpoints 分别填 traffic（流量推导）或 manual（人工确认）或 agent"},
			"source": str("来源标签，默认 agent"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.models == nil || t.taskID <= 0 {
				return actool.Errorf("application_model_set 需要任务上下文和模型存储；当前运行未配置"), nil
			}
			var a struct {
				Name       string                    `json:"name"`
				Platform   string                    `json:"platform"`
				Roles      []db.ApplicationRole      `json:"roles"`
				Tenants    []db.ApplicationTenant    `json:"tenants"`
				Objects    []db.ApplicationObject    `json:"objects"`
				States     []db.ApplicationState     `json:"states"`
				Invariants []db.ApplicationInvariant `json:"invariants"`
				Endpoints  []db.ApplicationEndpoint  `json:"endpoints"`
				Provenance map[string]string         `json:"provenance"`
				Source     string                    `json:"source"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("application_model_set 参数不是合法 JSON：" + err.Error()), nil
			}
			model, err := t.models.UpsertApplicationModel(db.ApplicationModelInput{
				TaskID: t.taskID, Name: a.Name, Platform: a.Platform,
				Roles: a.Roles, Tenants: a.Tenants, Objects: a.Objects, States: a.States,
				Invariants: a.Invariants, Endpoints: a.Endpoints,
				Provenance: a.Provenance, Source: a.Source,
			})
			if err != nil {
				return actool.Errorf("写入应用模型失败：" + err.Error()), nil
			}
			out := map[string]any{"id": model.ID, "name": model.Name, "provenance": model.Provenance}
			for key, value := range applicationModelCounts(model) {
				out[key] = value
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) applicationModelList() actool.CoreTool {
	return readTool("application_model_list",
		"列出本任务业务应用模型摘要（角色/租户/对象/状态/不变量/接口数与更新时间）。",
		obj(map[string]any{"limit": intp("返回模型上限，默认 20，最大 100")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.models == nil || t.taskID <= 0 {
				return actool.Errorf("application_model_list 需要任务上下文和模型存储；当前运行未配置"), nil
			}
			var a struct {
				Limit int `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("application_model_list 参数不是合法 JSON：" + err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > 100 {
				limit = 100
			}
			models, err := t.models.ListApplicationModels(t.taskID, limit)
			if err != nil {
				return actool.Errorf("读取应用模型失败：" + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(models))
			for _, model := range models {
				out = append(out, applicationModelSummary(model))
			}
			return jsonResult(map[string]any{"models": out, "limit": limit})
		})
}

func (t *ToolSet) plannerApplicationModels(limit int) []map[string]any {
	if t == nil || t.models == nil || t.taskID <= 0 {
		return []map[string]any{}
	}
	if limit <= 0 {
		limit = 5
	}
	models, err := t.models.ListApplicationModels(t.taskID, limit)
	if err != nil {
		return []map[string]any{}
	}
	out := make([]map[string]any, 0, len(models))
	for _, model := range models {
		out = append(out, applicationModelSummary(model))
	}
	return out
}

// compactApplicationModels is the planner projection: names and counts only,
// capped at five models.
func (t *ToolSet) compactApplicationModels() []map[string]any {
	models := t.plannerApplicationModels(5)
	out := make([]map[string]any, 0, len(models))
	for _, model := range models {
		out = append(out, map[string]any{
			"name": model["name"], "platform": model["platform"], "counts": model["counts"],
		})
	}
	return out
}

func businessEndpointLabel(endpoint db.ApplicationEndpoint) string {
	method := strings.ToUpper(strings.TrimSpace(endpoint.Method))
	path := strings.TrimSpace(endpoint.Path)
	if method == "" {
		return path
	}
	return method + " " + path
}

func matchingEndpoints(model db.ApplicationModel, objectName string) []db.ApplicationEndpoint {
	objectName = strings.ToLower(strings.TrimSpace(objectName))
	out := make([]db.ApplicationEndpoint, 0, len(model.Endpoints))
	for _, endpoint := range model.Endpoints {
		if strings.ToLower(strings.TrimSpace(endpoint.Object)) == objectName {
			out = append(out, endpoint)
		}
	}
	return out
}

type BusinessHypothesis struct {
	Group            string         `json:"group"`
	Variables        map[string]any `json:"variables"`
	Invariant        string         `json:"invariant"`
	EntryPoints      []string       `json:"entry_points"`
	Expected         string         `json:"expected"`
	EvidenceRequired []string       `json:"evidence_required"`
	SuggestedTools   []string       `json:"suggested_tools"`
}

func businessGroupLabel(group string) string {
	switch group {
	case "identity":
		return "A/B 身份"
	case "entrypoint":
		return "入口一致性"
	case "bfla":
		return "功能权限"
	case "tenant":
		return "租户A/租户B"
	case "state":
		return "状态机"
	case "race":
		return "竞态/重复计算"
	default:
		return group
	}
}

func businessHypothesis(group string, variables map[string]any, invariant string, entryPoints []string, expected string, evidence []string) map[string]any {
	return map[string]any{
		"group": businessGroupLabel(group), "variables": variables, "invariant": invariant,
		"entry_points": entryPoints, "expected": expected,
		"evidence_required": evidence, "suggested_tools": []string{"http_request", "business_probe"},
	}
}

func generateBusinessHypotheses(model db.ApplicationModel, kind string) []map[string]any {
	out := make([]map[string]any, 0, 16)
	want := func(group string) bool {
		switch kind {
		case "", "all":
			return true
		case "identity":
			return group == "identity" || group == "entrypoint" || group == "bfla"
		case "bfla":
			return group == "bfla"
		case "tenant":
			return group == "tenant"
		case "state":
			return group == "state"
		case "race":
			return group == "race"
		default:
			return false
		}
	}
	for _, object := range model.Objects {
		endpoints := matchingEndpoints(model, object.Name)
		if len(endpoints) == 0 {
			continue
		}
		entryPoints := make([]string, 0, len(endpoints))
		for _, endpoint := range endpoints {
			entryPoints = append(entryPoints, businessEndpointLabel(endpoint))
		}
		if strings.TrimSpace(object.OwnerField) != "" && want("identity") {
			out = append(out, businessHypothesis("identity", map[string]any{
				"object": object.Name, "id_field": object.IDField, "owner_field": object.OwnerField,
				"actor": "A", "victim": "B",
			}, "对象 "+object.Name+" 的 "+object.OwnerField+" 必须匹配当前身份", entryPoints,
				"A 用户读取/修改 B 用户的对象应被拒绝", []string{"A/B 两个会话", "同一对象 id", "两组请求与响应差异"}))
		}
		if len(endpoints) >= 2 && want("identity") {
			out = append(out, businessHypothesis("entrypoint", map[string]any{
				"object": object.Name, "entry_points": entryPoints,
			}, "同一对象在不同入口必须执行一致的权限检查", entryPoints,
				"不同入口对同一对象的越权结果应一致", []string{"同对象在不同入口的请求", "响应状态/正文对照"}))
		}
		if strings.TrimSpace(object.TenantField) != "" && want("tenant") {
			out = append(out, businessHypothesis("tenant", map[string]any{
				"object": object.Name, "tenant_field": object.TenantField,
			}, "对象 "+object.Name+" 的 "+object.TenantField+" 必须与当前租户一致", entryPoints,
				"当前租户替换对象 id 后访问其他租户对象应被拒绝", []string{"两个租户会话", "替换对象 id 的请求/响应"}))
		}
	}
	allEntries := make([]string, 0, len(model.Endpoints))
	for _, endpoint := range model.Endpoints {
		allEntries = append(allEntries, businessEndpointLabel(endpoint))
	}
	if want("bfla") {
		for _, endpoint := range model.Endpoints {
			requiredRole := strings.TrimSpace(endpoint.Role)
			if requiredRole == "" {
				continue
			}
			label := businessEndpointLabel(endpoint)
			out = append(out, businessHypothesis("bfla", map[string]any{
				"endpoint": label, "required_role": requiredRole, "object": endpoint.Object,
			}, "入口 "+label+" 必须校验声明的功能角色 "+requiredRole,
				[]string{label}, "不具备 "+requiredRole+" 的已认证身份调用该入口应被拒绝",
				[]string{"低权限身份与合法角色的两组会话", "同一入口的请求/响应状态与业务结果", "角色变更前后的对象状态"}))
		}
	}
	if want("state") {
		for _, state := range model.States {
			if len(state.Transitions) == 0 {
				continue
			}
			var transitions []string
			for _, transition := range state.Transitions {
				transitions = append(transitions, transition.From+"→"+transition.To)
			}
			out = append(out, businessHypothesis("state", map[string]any{
				"state": state.Name, "transitions": transitions,
			}, "状态只能沿声明的合法迁移前进，重复/乱序/回退不得改变业务结果", allEntries,
				"跳过中间状态、回退或重放请求应被拒绝或保持幂等", []string{"合法与非法迁移的请求序列", "对象最终状态与审计记录"}))
		}
	}
	if want("race") {
		for _, invariant := range model.Invariants {
			text := strings.ToLower(invariant.Name + " " + invariant.Description + " " + invariant.Check)
			keywords := []string{"金额", "折扣", "库存", "积分", "余额", "价格", "优惠", "balance", "discount", "stock", "points", "coupon", "quantity", "credit", "price"}
			hit := ""
			for _, keyword := range keywords {
				if strings.Contains(text, strings.ToLower(keyword)) {
					hit = keyword
					break
				}
			}
			if hit == "" {
				continue
			}
			out = append(out, businessHypothesis("race", map[string]any{
				"invariant": invariant.Name, "keyword": hit,
			}, invariant.Name+"："+invariant.Description, allEntries,
				"并发重复提交不得重复计算、扣减或发放", []string{"并发请求/单包攻击记录", "账户余额/库存/积分前后值"}))
		}
	}
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

func (t *ToolSet) businessHypotheses() actool.CoreTool {
	return readTool("business_hypotheses",
		"从业务应用模型确定性生成测试计划候选（identity/bfla/tenant/state/race），列出对照组、变量、不变量、入口、预期与所需证据。只读，不执行网络请求，不输出 finding；候选仍需 http_request/business_probe 实际验证。",
		obj(map[string]any{
			"application_model": str("模型名称"),
			"kind":              map[string]any{"type": "string", "enum": []string{"identity", "bfla", "tenant", "state", "race", "all"}, "description": "候选类别，默认 all；identity 包含对象归属、入口一致性与功能权限（bfla）"},
		}, "application_model"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.models == nil || t.taskID <= 0 {
				return actool.Errorf("business_hypotheses 需要任务上下文和模型存储；当前运行未配置"), nil
			}
			var a struct {
				ApplicationModel string `json:"application_model"`
				Kind             string `json:"kind"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("business_hypotheses 参数不是合法 JSON：" + err.Error()), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			if kind == "" {
				kind = "all"
			}
			switch kind {
			case "identity", "bfla", "tenant", "state", "race", "all":
			default:
				return actool.Errorf("kind 必须是 identity、bfla、tenant、state、race 或 all"), nil
			}
			model, err := t.models.GetApplicationModel(t.taskID, a.ApplicationModel)
			if err != nil {
				return actool.Errorf("读取应用模型失败：" + err.Error()), nil
			}
			if model == nil {
				return actool.Errorf("应用模型不存在：" + strings.TrimSpace(a.ApplicationModel)), nil
			}
			candidates := generateBusinessHypotheses(*model, kind)
			out := map[string]any{
				"application_model": model.Name, "kind": kind,
				"candidates": candidates, "count": len(candidates),
				"note": "候选只是业务验证计划，不是 finding；必须在实际请求后由 http_request/business_probe 证据确认",
			}
			if len(candidates) == 0 {
				out["note"] = "模型缺少对象/入口/状态迁移/不变量，未生成候选；请先补全模型"
			}
			return jsonResult(out)
		})
}
