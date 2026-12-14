package server

import (
	"net/http"
	"sort"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// toolHealth reports catalog/runtime binding drift: an enabled built-in tool
// bound to an agent but absent from the runtime registry can never be called,
// while a runtime tool missing from the catalog has no editable binding. OAST
// tools appear under missing_runtime while the listener is stopped, which is the
// exact "panel has it, worker does not" case this check exists to surface.
func (s *Server) toolHealth(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库不可用")
		return
	}
	catalog, err := s.m.pg.ListTools()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	runtime := make(map[string]bool, len(catalog))
	domain := s.toolReg
	if domain == nil {
		domain = buildDomainRegWithManager(s.m)
	}
	for _, tool := range domain {
		runtime[tool.Name()] = true
	}
	hostTools, _ := s.hostTools()
	for _, tool := range hostTools {
		runtime[tool.Name()] = true
	}
	for _, tool := range actool.DefaultTools() {
		runtime[tool.Name()] = true
	}
	seeded := make(map[string]bool, len(catalog))
	missingRuntime := make([]string, 0)
	unseededRuntime := make([]string, 0)
	for _, tool := range catalog {
		seeded[tool.Key] = true
		if tool.System && tool.Enabled && len(tool.Agents) > 0 && !runtime[tool.Key] {
			missingRuntime = append(missingRuntime, tool.Key)
		}
	}
	for key := range runtime {
		if !seeded[key] {
			unseededRuntime = append(unseededRuntime, key)
		}
	}
	sort.Strings(missingRuntime)
	sort.Strings(unseededRuntime)
	report, err := s.m.pg.ToolErrorKindCounts()
	if err != nil {
		report = db.EmptyToolErrorKindSummary()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runtime_tools":    len(runtime),
		"catalog_tools":    len(catalog),
		"missing_runtime":  missingRuntime,
		"unseeded_runtime": unseededRuntime,
		"tool_error_kinds": report.Counts,
		// A row stored before the unified vocabulary keeps its own value here.
		"tool_error_legacy_kinds": report.LegacyKinds,
		"error_kind_note": "按工具与统一错误类别统计最近 7 天失败，类别为 auth_rejected、permission_denied、" +
			"target_denied、not_found、transport、timeout、parameter、method_unsupported、tool_defect、" +
			"policy_denied、unknown；target_denied 是目标拒绝、policy_denied 是平台策略拒绝，两者都不计为工具缺陷；" +
			"词表外的历史取值计入 unknown 并在 tool_error_legacy_kinds 单列",
	})
}
