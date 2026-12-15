package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const proxyPoolMaxBody = 1 << 20

func decodeProxyPoolBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, proxyPoolMaxBody)
	return io.ReadAll(r.Body)
}

func writeProxyPoolError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errProxyPoolNotFound):
		writeErr(w, 404, err.Error())
	case errors.Is(err, errProxyPoolInvalid):
		writeErr(w, 400, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

func parseProxyEntryID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%w: 条目 ID 无效", errProxyPoolInvalid)
	}
	return id, nil
}

func (s *Server) getProxyPool(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	writeJSON(w, 200, s.m.ProxyPoolPayload())
}

func (s *Server) createProxyPoolEntries(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	body, err := decodeProxyPoolBody(w, r)
	if err != nil {
		writeErr(w, 400, "读取请求失败: "+err.Error())
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeErr(w, 400, "请求体不能为空")
		return
	}
	if trimmed[0] == '[' {
		var inputs []ProxyPoolEntryInput
		if err := json.Unmarshal(trimmed, &inputs); err != nil {
			writeErr(w, 400, "解析批量导入数据失败: "+err.Error())
			return
		}
		if len(inputs) == 0 {
			writeErr(w, 400, "批量导入至少包含一个条目")
			return
		}
		results := s.m.ProxyPoolAddEntries(inputs)
		payload := s.m.ProxyPoolPayload()
		writeJSON(w, 200, map[string]any{
			"entries": payload.Entries, "active_id": payload.ActiveID,
			"settings": payload.Settings, "switches": payload.Switches,
			"effective_proxy": payload.EffectiveProxy, "fallback_proxy": payload.FallbackProxy,
			"global_proxy": payload.GlobalProxy, "status": payload.Status,
			"available_count": payload.AvailableCount, "paused_task_ids": payload.PausedTaskIDs,
			"results": results,
		})
		return
	}
	var req struct {
		Name    string                `json:"name"`
		URL     string                `json:"url"`
		Enabled *bool                 `json:"enabled"`
		Entries []ProxyPoolEntryInput `json:"entries"`
	}
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeErr(w, 400, "解析请求失败: "+err.Error())
		return
	}
	if req.Entries != nil {
		if len(req.Entries) == 0 {
			writeErr(w, 400, "批量导入至少包含一个条目")
			return
		}
		results := s.m.ProxyPoolAddEntries(req.Entries)
		payload := s.m.ProxyPoolPayload()
		writeJSON(w, 200, map[string]any{
			"entries": payload.Entries, "active_id": payload.ActiveID,
			"settings": payload.Settings, "switches": payload.Switches,
			"effective_proxy": payload.EffectiveProxy, "fallback_proxy": payload.FallbackProxy,
			"global_proxy": payload.GlobalProxy, "status": payload.Status,
			"available_count": payload.AvailableCount, "paused_task_ids": payload.PausedTaskIDs,
			"results": results,
		})
		return
	}
	view, err := s.m.ProxyPoolAddEntry(ProxyPoolEntryInput{Name: req.Name, URL: req.URL, Enabled: req.Enabled})
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	payload := s.m.ProxyPoolPayload()
	writeJSON(w, 201, map[string]any{
		"entry": view, "entries": payload.Entries, "active_id": payload.ActiveID,
		"settings": payload.Settings, "switches": payload.Switches,
		"effective_proxy": payload.EffectiveProxy, "fallback_proxy": payload.FallbackProxy,
		"global_proxy": payload.GlobalProxy, "status": payload.Status,
		"available_count": payload.AvailableCount, "paused_task_ids": payload.PausedTaskIDs,
	})
}

func (s *Server) updateProxyPoolEntry(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	id, err := parseProxyEntryID(r)
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	body, err := decodeProxyPoolBody(w, r)
	if err != nil {
		writeErr(w, 400, "读取请求失败: "+err.Error())
		return
	}
	var req struct {
		Name    *string `json:"name"`
		URL     *string `json:"url"`
		Enabled *bool   `json:"enabled"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "解析请求失败: "+err.Error())
		return
	}
	view, err := s.m.ProxyPoolUpdateEntry(id, req.Name, req.URL, req.Enabled)
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	if err := s.rebuildAgentsAfterProxyChange(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	payload := s.m.ProxyPoolPayload()
	writeJSON(w, 200, map[string]any{
		"entry": view, "entries": payload.Entries, "active_id": payload.ActiveID,
		"settings": payload.Settings, "switches": payload.Switches,
		"effective_proxy": payload.EffectiveProxy, "fallback_proxy": payload.FallbackProxy,
		"global_proxy": payload.GlobalProxy, "status": payload.Status,
		"available_count": payload.AvailableCount, "paused_task_ids": payload.PausedTaskIDs,
	})
}

func (s *Server) deleteProxyPoolEntry(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	id, err := parseProxyEntryID(r)
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	if err := s.m.ProxyPoolDeleteEntry(id); err != nil {
		writeProxyPoolError(w, err)
		return
	}
	if err := s.rebuildAgentsAfterProxyChange(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.m.ProxyPoolPayload())
}

func (s *Server) activateProxyPoolEntry(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	id, err := parseProxyEntryID(r)
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	s.finishProxyPoolActivation(w, id)
}

func (s *Server) activateProxyPoolEntryByBody(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	body, err := decodeProxyPoolBody(w, r)
	if err != nil {
		writeErr(w, 400, "读取请求失败: "+err.Error())
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "解析请求失败: "+err.Error())
		return
	}
	if req.ID <= 0 {
		writeErr(w, 400, "条目 id 无效")
		return
	}
	s.finishProxyPoolActivation(w, req.ID)
}

func (s *Server) finishProxyPoolActivation(w http.ResponseWriter, id int64) {
	view, err := s.m.ProxyPoolActivateEntry(id, "manual")
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	if err := s.rebuildAgentsAfterProxyChange(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	payload := s.m.ProxyPoolPayload()
	writeJSON(w, 200, map[string]any{
		"entry": view, "entries": payload.Entries, "active_id": payload.ActiveID,
		"settings": payload.Settings, "switches": payload.Switches,
		"effective_proxy": payload.EffectiveProxy, "fallback_proxy": payload.FallbackProxy,
		"global_proxy": payload.GlobalProxy, "status": payload.Status,
		"available_count": payload.AvailableCount, "paused_task_ids": payload.PausedTaskIDs,
	})
}

func (s *Server) testProxyPoolEntry(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	id, err := parseProxyEntryID(r)
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	body, err := decodeProxyPoolBody(w, r)
	if err != nil {
		writeErr(w, 400, "读取请求失败: "+err.Error())
		return
	}
	var req struct {
		ProbeURL string `json:"probe_url"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, 400, "解析请求失败: "+err.Error())
			return
		}
	}
	res, err := s.m.ProxyPoolTestEntry(r.Context(), id, req.ProbeURL)
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) testProxyPoolURL(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	body, err := decodeProxyPoolBody(w, r)
	if err != nil {
		writeErr(w, 400, "读取请求失败: "+err.Error())
		return
	}
	var req struct {
		URL      string `json:"url"`
		ProbeURL string `json:"probe_url"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "解析请求失败: "+err.Error())
		return
	}
	res, err := s.m.ProxyPoolTestURL(r.Context(), req.URL, req.ProbeURL)
	if err != nil {
		writeProxyPoolError(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) putProxyPoolSettings(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.proxyPool == nil {
		writeErr(w, 503, "代理池不可用")
		return
	}
	body, err := decodeProxyPoolBody(w, r)
	if err != nil {
		writeErr(w, 400, "读取请求失败: "+err.Error())
		return
	}
	var patch ProxyPoolSettingsPatch
	if err := json.Unmarshal(body, &patch); err != nil {
		writeErr(w, 400, "解析请求失败: "+err.Error())
		return
	}
	if _, err := s.m.ProxyPoolUpdateSettings(patch); err != nil {
		writeProxyPoolError(w, err)
		return
	}
	writeJSON(w, 200, s.m.ProxyPoolPayload())
}

// rebuildAgentsAfterProxyChange refreshes agent egress config after the effective
// upstream changed. Requires no Server lock held.
func (s *Server) rebuildAgentsAfterProxyChange() error {
	if s == nil || s.m == nil {
		return nil
	}
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if !on {
		return nil
	}
	return s.applyLLM(cfg)
}

// ---- task pause/resume driven by proxy pool availability ----

func (s *Server) loadProxyPausedTasksLocked() {
	if s.proxyPausedReady {
		return
	}
	s.proxyPausedTasks = map[string]bool{}
	s.proxyPausedReady = true
	if s.m == nil || s.m.pg == nil {
		return
	}
	raw, ok, err := s.m.pg.GetSetting(settingProxyPoolPausedTask)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		log.Printf("[proxy-pool] 解析代理池暂停任务记录失败: %v", err)
		return
	}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			s.proxyPausedTasks[id] = true
		}
	}
}

func (s *Server) saveProxyPausedTasksLocked() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	ids := make([]string, 0, len(s.proxyPausedTasks))
	for id := range s.proxyPausedTasks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	b, err := json.Marshal(ids)
	if err != nil {
		return
	}
	if err := s.m.pg.SetSetting(settingProxyPoolPausedTask, string(b)); err != nil {
		log.Printf("[proxy-pool] 保存代理池暂停任务记录失败: %v", err)
	}
}

// reconcileProxyPoolTasks pauses running tasks when every enabled pool entry is
// unavailable, and resumes ONLY tasks that this mechanism paused once at least one
// enabled entry is healthy again (or the pool is removed/emptied and global_proxy
// fallback is in effect).
func (s *Server) reconcileProxyPoolTasks() {
	if s == nil || s.m == nil || s.m.proxyPool == nil {
		return
	}
	unavailable := s.m.ProxyPoolUnavailable()
	recovered := !unavailable && s.m.ProxyPoolActiveHealthy()

	s.proxyPauseMu.Lock()
	s.loadProxyPausedTasksLocked()
	ids := make([]string, 0, len(s.proxyPausedTasks))
	for id := range s.proxyPausedTasks {
		ids = append(ids, id)
	}
	s.proxyPauseMu.Unlock()

	if unavailable {
		var added []string
		for _, t := range s.m.List() {
			if t == nil {
				continue
			}
			lifecycle := t.lifecycleSnapshot()
			if lifecycle.Paused || lifecycle.Queued || lifecycle.EmergencyStopped || isTerminalStatus(lifecycle.Status) {
				continue
			}
			if s.engine.IsDeleting(t.ID) || s.engine.IsPaused(t.ID) {
				continue
			}
			if _, err := s.applyTaskControlWithCause(t, "pause",
				agent.Causef("paused_by_proxy_pool", "代理池无可用条目", "所有启用的代理条目均不可用，任务已暂停等待代理恢复")); err != nil {
				log.Printf("[proxy-pool] 暂停任务 #%s 失败: %v", t.ID, err)
				continue
			}
			added = append(added, t.ID)
			s.engine.emitActivity(t, db.Activity{
				Worker: "system", Kind: "text", IsError: true,
				Summary: "代理池无可用条目，任务已暂停",
				Detail:  "所有启用的代理条目均处于不可用状态；至少一个条目恢复健康后，仅由代理池暂停的任务会自动继续。",
			})
		}
		if len(added) > 0 {
			s.proxyPauseMu.Lock()
			s.loadProxyPausedTasksLocked()
			for _, id := range added {
				s.proxyPausedTasks[id] = true
			}
			s.saveProxyPausedTasksLocked()
			s.proxyPauseMu.Unlock()
		}
		return
	}
	if !recovered || len(ids) == 0 {
		return
	}
	var resumed []string
	for _, id := range ids {
		t, ok := s.m.Task(id)
		if !ok || t == nil {
			resumed = append(resumed, id)
			continue
		}
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) || lifecycle.EmergencyStopped || !lifecycle.Paused {
			resumed = append(resumed, id)
			continue
		}
		if _, err := s.admitPausedTask(t); err != nil {
			log.Printf("[proxy-pool] 自动继续任务 #%s 失败: %v", id, err)
			continue
		}
		resumed = append(resumed, id)
		s.engine.emitActivity(t, db.Activity{
			Worker: "system", Kind: "text",
			Summary: "代理池已恢复，任务自动继续",
		})
	}
	if len(resumed) > 0 {
		s.proxyPauseMu.Lock()
		s.loadProxyPausedTasksLocked()
		for _, id := range resumed {
			delete(s.proxyPausedTasks, id)
		}
		s.saveProxyPausedTasksLocked()
		s.proxyPauseMu.Unlock()
	}
}
