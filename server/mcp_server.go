package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	mcpProtocolVersion   = "2025-06-18"
	maxMCPRequestBody    = 1 << 20
	mcpToolCallTimeout   = 30 * time.Second
	mcpCreateLimitPerMin = 10
	mcpCreateLimitWindow = time.Minute
)

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpRPCError    `json:"error,omitempty"`
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolCallResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
}

// mcpCreateRateLimiter 是按令牌隔离的内存滑动窗口，只限制外部 MCP 的创建任务速率。
type mcpCreateRateLimiter struct {
	mu      sync.Mutex
	seq     uint64
	entries map[int64][]mcpCreateReservation
}

type mcpCreateReservation struct {
	id uint64
	at time.Time
}

func (l *mcpCreateRateLimiter) reserve(tokenID int64) (uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = map[int64][]mcpCreateReservation{}
	}
	now := time.Now()
	cutoff := now.Add(-mcpCreateLimitWindow)
	previous := l.entries[tokenID]
	kept := make([]mcpCreateReservation, 0, len(previous)+1)
	for _, entry := range previous {
		if entry.at.After(cutoff) {
			kept = append(kept, entry)
		}
	}
	if len(kept) >= mcpCreateLimitPerMin {
		l.entries[tokenID] = kept
		return 0, false
	}
	l.seq++
	id := l.seq
	kept = append(kept, mcpCreateReservation{id: id, at: now})
	l.entries[tokenID] = kept
	return id, true
}

func (l *mcpCreateRateLimiter) release(tokenID int64, reservation uint64) {
	if reservation == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entries := l.entries[tokenID]
	for i, entry := range entries {
		if entry.id == reservation {
			l.entries[tokenID] = append(entries[:i], entries[i+1:]...)
			return
		}
	}
}

func mcpRequestID(req mcpRPCRequest) json.RawMessage {
	if len(req.ID) == 0 {
		return json.RawMessage("null")
	}
	return req.ID
}

func writeMCPResponse(w http.ResponseWriter, status int, resp mcpRPCResponse) {
	writeJSON(w, status, resp)
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeMCPResponse(w, http.StatusOK, mcpRPCResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func writeMCPRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	writeMCPResponse(w, status, mcpRPCResponse{JSONRPC: "2.0", ID: id, Error: &mcpRPCError{Code: code, Message: message}})
}

func mcpMaskToken(token string) string {
	if len(token) <= 8 {
		return "***"
	}
	return token[:8] + "…"
}

func mcpSourceIP(r *http.Request) string {
	raw := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return raw
}

func mcpTokenAllowsSource(tok *db.MCPToken, sourceIP string) bool {
	if tok == nil || len(tok.AllowedCIDRs) == 0 {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(sourceIP))
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, raw := range tok.AllowedCIDRs {
		_, network, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil || network == nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) authenticateMCPRequest(w http.ResponseWriter, r *http.Request) (*db.MCPToken, string, bool) {
	sourceIP := mcpSourceIP(r)
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < len("Bearer ") || !strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
		writeMCPRPCError(w, http.StatusUnauthorized, nil, -32001, "未授权：缺少 Bearer API Token")
		return nil, sourceIP, false
	}
	plaintext := strings.TrimSpace(header[len("Bearer "):])
	if plaintext == "" {
		writeMCPRPCError(w, http.StatusUnauthorized, nil, -32001, "未授权：缺少 Bearer API Token")
		return nil, sourceIP, false
	}
	if s.m == nil || s.m.pg == nil {
		writeMCPRPCError(w, http.StatusServiceUnavailable, nil, -32603, "认证服务暂时不可用")
		return nil, sourceIP, false
	}
	tok, err := s.m.pg.AuthenticateMCPToken(plaintext)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrMCPTokenInvalid):
			log.Printf("[mcp] 认证失败 source_ip=%s token_prefix=%s reason=invalid", sourceIP, mcpMaskToken(plaintext))
			writeMCPRPCError(w, http.StatusUnauthorized, nil, -32001, "未授权：API Token 无效")
		case errors.Is(err, db.ErrMCPTokenExpired):
			log.Printf("[mcp] 认证失败 source_ip=%s token_prefix=%s reason=expired", sourceIP, mcpMaskToken(plaintext))
			writeMCPRPCError(w, http.StatusUnauthorized, nil, -32001, "未授权：API Token 已过期")
		case errors.Is(err, db.ErrMCPTokenRevoked):
			log.Printf("[mcp] 认证失败 source_ip=%s token_prefix=%s reason=revoked", sourceIP, mcpMaskToken(plaintext))
			writeMCPRPCError(w, http.StatusUnauthorized, nil, -32001, "未授权：API Token 已吊销")
		default:
			log.Printf("[mcp] 认证查询失败 source_ip=%s token_prefix=%s: %v", sourceIP, mcpMaskToken(plaintext), err)
			writeMCPRPCError(w, http.StatusServiceUnavailable, nil, -32603, "认证服务暂时不可用")
		}
		return nil, sourceIP, false
	}
	if !mcpTokenAllowsSource(tok, sourceIP) {
		const msg = "来源地址不在令牌允许的 CIDR 范围内"
		log.Printf("[mcp] 来源拒绝 source_ip=%s token_id=%d token_name=%q", sourceIP, tok.ID, tok.Name)
		if auditErr := s.auditMCPCall(tok, "auth", 0, map[string]any{}, false, "source_denied", msg, 0, sourceIP); auditErr != nil {
			log.Printf("[mcp] 来源拒绝审计写入失败 token_id=%d source_ip=%s: %v", tok.ID, sourceIP, auditErr)
		}
		writeMCPRPCError(w, http.StatusForbidden, nil, -32001, msg)
		return nil, sourceIP, false
	}
	return tok, sourceIP, true
}

// mcpGetUnsupported 对 GET /mcp 返回明确的 405；本服务端只支持 POST JSON 响应。
func (s *Server) mcpGetUnsupported(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Allow", "POST")
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
		"error": "不支持 GET /mcp 长连接（SSE）；请使用 POST /mcp 发送 JSON-RPC 2.0 请求",
	})
}

// mcpEndpoint 是外部受控 MCP 服务端的 Streamable HTTP JSON-RPC 入口。
func (s *Server) mcpEndpoint(w http.ResponseWriter, r *http.Request) {
	tok, sourceIP, ok := s.authenticateMCPRequest(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMCPRequestBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeMCPRPCError(w, http.StatusRequestEntityTooLarge, nil, -32600, "请求正文超过 1MiB 限制")
			return
		}
		writeMCPRPCError(w, http.StatusBadRequest, nil, -32700, "读取请求正文失败："+err.Error())
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		writeMCPRPCError(w, http.StatusBadRequest, nil, -32700, "JSON 解析失败：请求正文为空")
		return
	}
	var req mcpRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeMCPRPCError(w, http.StatusBadRequest, nil, -32700, "JSON 解析失败："+err.Error())
		return
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		writeMCPRPCError(w, http.StatusBadRequest, mcpRequestID(req), -32600, "无效的 JSON-RPC 2.0 请求")
		return
	}
	if req.Method == "notifications/initialized" || (len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/")) {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	id := mcpRequestID(req)
	switch req.Method {
	case "initialize":
		writeMCPResult(w, id, map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "EdgeRunner", "version": BuildVersion},
		})
	case "tools/list":
		writeMCPResult(w, id, map[string]any{"tools": mcpToolsForToken(tok)})
	case "tools/call":
		s.mcpHandleToolsCall(w, r, tok, id, req.Params, sourceIP)
	default:
		writeMCPRPCError(w, http.StatusOK, id, -32601, "未知方法："+req.Method)
	}
}

type mcpToolDefinition struct {
	Name          string
	Description   string
	InputSchema   map[string]any
	RequiredScope string
}

func mcpObjSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func mcpTaskIDSchema() map[string]any {
	return map[string]any{"type": "string", "description": "任务 id（数字或数字字符串）"}
}

func mcpToolDefs() []mcpToolDefinition {
	return []mcpToolDefinition{
		{
			Name:          "list_tasks",
			Description:   "列出任务的安全摘要（id/name/description/goal/status/created_at/updated_at），可按状态筛选并限制返回数量。",
			RequiredScope: db.MCPScopeRead,
			InputSchema: mcpObjSchema(map[string]any{
				"limit":  map[string]any{"type": "integer", "description": "返回条数，默认 20，最大 100"},
				"status": map[string]any{"type": "string", "description": "可选：created/running/paused/queued/done/failed/timeout"},
			}),
		},
		{
			Name:          "get_task",
			Description:   "读取单个任务的状态、目标进度与发现计数摘要（不返回 LLM 配置或秘密）。",
			RequiredScope: db.MCPScopeRead,
			InputSchema: mcpObjSchema(map[string]any{
				"task_id": mcpTaskIDSchema(),
			}, "task_id"),
		},
		{
			Name:          "list_findings",
			Description:   "列出指定任务的发现摘要（id/name/vulnclass/severity/status/triage_state/summary），不返回报告或流量正文。",
			RequiredScope: db.MCPScopeRead,
			InputSchema: mcpObjSchema(map[string]any{
				"task_id":  mcpTaskIDSchema(),
				"limit":    map[string]any{"type": "integer", "description": "返回条数，默认 20，最大 100"},
				"status":   map[string]any{"type": "string", "description": "可选：finding 状态过滤"},
				"severity": map[string]any{"type": "string", "description": "可选：critical/high/medium/low"},
			}, "task_id"),
		},
		{
			Name:          "create_task",
			Description:   "创建并触发任务，复用现有任务准入、授权范围与启动流程；受每令牌每分钟创建次数限制。",
			RequiredScope: db.MCPScopeTaskCreate,
			InputSchema: mcpObjSchema(map[string]any{
				"name":                   map[string]any{"type": "string", "description": "可选任务名称"},
				"description":            map[string]any{"type": "string", "description": "任务描述"},
				"goal":                   map[string]any{"type": "string", "description": "任务目标"},
				"engagement_type":        map[string]any{"type": "string", "description": "任务类型：benchmark/src/internal/ad/cloud/mobile/binary/whitebox；必须明确提供"},
				"authorized_cidrs":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选预授权内网 CIDR 列表"},
				"timeout_seconds":        map[string]any{"type": "integer", "description": "可选任务超时秒数，0 为不限"},
				"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "可选 planner 心跳间隔秒数"},
				"coverage_enabled":       map[string]any{"type": "boolean", "description": "可选资产覆盖度开关"},
				"seed_first_intent":      map[string]any{"type": "boolean", "description": "可选创建时直接下发种子意图"},
				"auto_pivot_scope":       map[string]any{"type": "boolean", "description": "可选自动跳板范围开关"},
			}, "description", "goal", "engagement_type"),
		},
		{
			Name:          "pause_task",
			Description:   "暂停指定任务的 planner/worker 执行，复用现有暂停状态机。",
			RequiredScope: db.MCPScopeTaskControl,
			InputSchema: mcpObjSchema(map[string]any{
				"task_id": mcpTaskIDSchema(),
			}, "task_id"),
		},
		{
			Name:          "resume_task",
			Description:   "恢复已暂停的任务，复现有队列与并发准入逻辑。",
			RequiredScope: db.MCPScopeTaskControl,
			InputSchema: mcpObjSchema(map[string]any{
				"task_id": mcpTaskIDSchema(),
			}, "task_id"),
		},
		{
			Name:          "add_task_hint",
			Description:   "向指定任务添加战略提示（复用现有 add_hint 写入与 planner 唤醒逻辑），返回回执摘要。",
			RequiredScope: db.MCPScopeTaskControl,
			InputSchema: mcpObjSchema(map[string]any{
				"task_id":      mcpTaskIDSchema(),
				"text":         map[string]any{"type": "string", "description": "提示内容"},
				"traffic_refs": agent.HintTrafficSchema(),
				"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：锚定的资产 id"},
			}, "task_id", "text"),
		},
	}
}

func mcpFindTool(name string) (mcpToolDefinition, bool) {
	for _, def := range mcpToolDefs() {
		if def.Name == name {
			return def, true
		}
	}
	return mcpToolDefinition{}, false
}

func tokenHasScope(tok *db.MCPToken, required string) bool {
	if tok == nil || required == "" {
		return false
	}
	for _, scope := range tok.Scopes {
		if scope == required {
			return true
		}
	}
	return false
}

func mcpToolsForToken(tok *db.MCPToken) []map[string]any {
	out := make([]map[string]any, 0)
	for _, def := range mcpToolDefs() {
		if !tokenHasScope(tok, def.RequiredScope) {
			continue
		}
		out = append(out, map[string]any{
			"name":        def.Name,
			"description": def.Description,
			"inputSchema": def.InputSchema,
		})
	}
	return out
}

type mcpCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type mcpToolOutcome struct {
	Text         string
	IsError      bool
	Allowed      bool
	Status       string
	ErrText      string
	TaskID       int64
	RPCErrorCode int
}

func mcpOKOutcome(text string, taskID int64) mcpToolOutcome {
	return mcpToolOutcome{Text: text, Allowed: true, Status: "ok", TaskID: taskID}
}

func mcpErrorOutcome(message string, taskID int64) mcpToolOutcome {
	return mcpToolOutcome{Text: message, IsError: true, Allowed: true, Status: "error", ErrText: message, TaskID: taskID}
}

func mcpDeniedOutcome(message string, taskID int64) mcpToolOutcome {
	return mcpToolOutcome{
		Text: message, IsError: true, Allowed: false, Status: "denied",
		ErrText: message, TaskID: taskID, RPCErrorCode: -32003,
	}
}

func mcpJSONOutcome(value any, taskID int64) mcpToolOutcome {
	raw, err := json.Marshal(value)
	if err != nil {
		return mcpErrorOutcome("序列化结果失败："+err.Error(), taskID)
	}
	return mcpOKOutcome(string(raw), taskID)
}

func (s *Server) auditMCPCall(tok *db.MCPToken, tool string, taskID int64, args map[string]any,
	allowed bool, status, errText string, durationMs int64, sourceIP string) error {
	if s.m == nil || s.m.pg == nil {
		err := errors.New("数据库未连接")
		log.Printf("[mcp] 审计写入失败 tool=%q status=%s source_ip=%s: %v", tool, status, sourceIP, err)
		return err
	}
	var tokenID int64
	var tokenName string
	if tok != nil {
		tokenID, tokenName = tok.ID, tok.Name
	}
	err := s.m.pg.AuditCall(db.MCPCallAudit{
		TokenID: tokenID, TokenName: tokenName, Tool: tool, TaskID: taskID,
		Arguments: args, Allowed: allowed, Status: status, Error: errText,
		DurationMs: durationMs, SourceIP: sourceIP,
	})
	if err != nil {
		log.Printf("[mcp] 审计写入失败 token_id=%d token_name=%q tool=%q status=%s source_ip=%s: %v",
			tokenID, tokenName, tool, status, sourceIP, err)
		return err
	}
	return nil
}

func (s *Server) mcpHandleToolsCall(w http.ResponseWriter, r *http.Request, tok *db.MCPToken,
	id json.RawMessage, paramsRaw json.RawMessage, sourceIP string) {
	started := time.Now()
	var params mcpCallParams
	if len(paramsRaw) == 0 || json.Unmarshal(paramsRaw, &params) != nil || strings.TrimSpace(params.Name) == "" {
		msg := "tools/call 参数无效：params.name 为必填"
		if err := s.auditMCPCall(tok, "", 0, map[string]any{}, false, "invalid_params", msg,
			time.Since(started).Milliseconds(), sourceIP); err != nil {
			log.Printf("[mcp] 无效调用审计写入失败 token_id=%d: %v", tok.ID, err)
		}
		writeMCPRPCError(w, http.StatusOK, id, -32602, msg)
		return
	}
	toolName := strings.TrimSpace(params.Name)
	args := map[string]any{}
	if len(bytes.TrimSpace(params.Arguments)) > 0 && string(bytes.TrimSpace(params.Arguments)) != "null" {
		decoder := json.NewDecoder(bytes.NewReader(params.Arguments))
		decoder.UseNumber()
		if err := decoder.Decode(&args); err != nil {
			msg := "tools/call 参数无效：arguments 必须是 JSON 对象"
			if audErr := s.auditMCPCall(tok, toolName, 0, map[string]any{}, false, "invalid_params", msg,
				time.Since(started).Milliseconds(), sourceIP); audErr != nil {
				log.Printf("[mcp] 无效参数审计写入失败 token_id=%d tool=%q: %v", tok.ID, toolName, audErr)
			}
			writeMCPRPCError(w, http.StatusOK, id, -32602, msg)
			return
		}
	}
	def, known := mcpFindTool(toolName)
	if !known {
		msg := "未知工具：" + toolName
		if err := s.auditMCPCall(tok, toolName, 0, args, false, "unknown_tool", msg,
			time.Since(started).Milliseconds(), sourceIP); err != nil {
			log.Printf("[mcp] 未知工具审计写入失败 token_id=%d tool=%q: %v", tok.ID, toolName, err)
		}
		writeMCPRPCError(w, http.StatusOK, id, -32602, msg)
		return
	}
	if !tokenHasScope(tok, def.RequiredScope) {
		msg := fmt.Sprintf("权限不足：工具 %s 需要 scope %s", toolName, def.RequiredScope)
		if err := s.auditMCPCall(tok, toolName, 0, args, false, "denied", msg,
			time.Since(started).Milliseconds(), sourceIP); err != nil {
			log.Printf("[mcp] 权限拒绝审计写入失败 token_id=%d tool=%q: %v", tok.ID, toolName, err)
		}
		writeMCPRPCError(w, http.StatusOK, id, -32003, msg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), mcpToolCallTimeout)
	defer cancel()
	outcome := s.executeMCPTool(ctx, tok, def, args)
	duration := time.Since(started).Milliseconds()
	auditErr := s.auditMCPCall(tok, toolName, outcome.TaskID, args, outcome.Allowed, outcome.Status,
		outcome.ErrText, duration, sourceIP)
	if auditErr != nil && outcome.Allowed {
		writeMCPRPCError(w, http.StatusOK, id, -32603, "调用审计写入失败，无法返回工具结果："+auditErr.Error())
		return
	}
	if outcome.RPCErrorCode != 0 {
		writeMCPRPCError(w, http.StatusOK, id, outcome.RPCErrorCode, outcome.ErrText)
		return
	}
	writeMCPResult(w, id, mcpToolCallResult{
		Content: []mcpContent{{Type: "text", Text: outcome.Text}},
		IsError: outcome.IsError,
	})
}

func (s *Server) executeMCPTool(ctx context.Context, tok *db.MCPToken, def mcpToolDefinition, args map[string]any) mcpToolOutcome {
	switch def.Name {
	case "list_tasks":
		return s.mcpListTasks(tok, args)
	case "get_task":
		return s.mcpGetTask(tok, args)
	case "list_findings":
		return s.mcpListFindings(tok, args)
	case "create_task":
		return s.mcpCreateTask(tok, args)
	case "pause_task":
		return s.mcpTaskControl(tok, args, "pause")
	case "resume_task":
		return s.mcpTaskControl(tok, args, "resume")
	case "add_task_hint":
		return s.mcpAddTaskHint(ctx, tok, args)
	default:
		return mcpErrorOutcome("未知工具："+def.Name, 0)
	}
}

func mcpTaskIDArg(args map[string]any, key string) (int64, string, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return 0, "", fmt.Errorf("%s 为必填", key)
	}
	var text string
	switch v := raw.(type) {
	case string:
		text = strings.TrimSpace(v)
	case json.Number:
		text = strings.TrimSpace(v.String())
	case float64:
		if v != float64(int64(v)) {
			return 0, "", fmt.Errorf("%s 必须为正整数", key)
		}
		text = strconv.FormatInt(int64(v), 10)
	default:
		return 0, "", fmt.Errorf("%s 必须为正整数", key)
	}
	id, err := strconv.ParseInt(text, 10, 64)
	if err != nil || id <= 0 {
		return 0, "", fmt.Errorf("%s 必须为正整数", key)
	}
	return id, strconv.FormatInt(id, 10), nil
}

func mcpOptionalStringArg(args map[string]any, key string) (string, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return "", nil
	}
	text, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s 必须为字符串", key)
	}
	return strings.TrimSpace(text), nil
}

func mcpIntArg(args map[string]any, key string) (int, bool, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return 0, false, nil
	}
	switch v := raw.(type) {
	case json.Number:
		n, err := strconv.ParseInt(v.String(), 10, 64)
		if err != nil {
			return 0, false, fmt.Errorf("%s 必须为整数", key)
		}
		return int(n), true, nil
	case float64:
		if v != float64(int64(v)) {
			return 0, false, fmt.Errorf("%s 必须为整数", key)
		}
		return int(int64(v)), true, nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, false, fmt.Errorf("%s 必须为整数", key)
		}
		return n, true, nil
	default:
		return 0, false, fmt.Errorf("%s 必须为整数", key)
	}
}

func mcpTaskAllowed(tok *db.MCPToken, taskID int64) bool {
	if tok == nil || len(tok.AllowedTaskIDs) == 0 {
		return true
	}
	for _, allowed := range tok.AllowedTaskIDs {
		if allowed == taskID {
			return true
		}
	}
	return false
}

func mcpTaskDeniedMessage(tok *db.MCPToken, taskID int64) string {
	if mcpTaskAllowed(tok, taskID) {
		return ""
	}
	return fmt.Sprintf("无权访问任务 #%d（该令牌仅允许访问指定任务）", taskID)
}

func validMCPTaskStatus(status string) bool {
	switch status {
	case "created", "running", "paused", "queued", "done", "failed", "timeout":
		return true
	}
	return false
}

func (s *Server) mcpTaskUpdatedAt(tasks []*Task) (map[int64]time.Time, error) {
	out := make(map[int64]time.Time, len(tasks))
	if len(tasks) == 0 {
		return out, nil
	}
	if s.m == nil || s.m.pg == nil {
		return out, errors.New("数据库未连接")
	}
	ids := make([]int64, 0, len(tasks))
	for _, t := range tasks {
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.m.pg.Query(`SELECT id, updated_at FROM tasks WHERE id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var updated time.Time
		if err := rows.Scan(&id, &updated); err != nil {
			return nil, err
		}
		out[id] = updated
	}
	return out, rows.Err()
}

func (s *Server) mcpListTasks(tok *db.MCPToken, args map[string]any) mcpToolOutcome {
	limit, provided, err := mcpIntArg(args, "limit")
	if err != nil {
		return mcpErrorOutcome(err.Error(), 0)
	}
	if !provided || limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	status, err := mcpOptionalStringArg(args, "status")
	if err != nil {
		return mcpErrorOutcome(err.Error(), 0)
	}
	if status != "" && !validMCPTaskStatus(status) {
		return mcpErrorOutcome("status 无效：可选 created/running/paused/queued/done/failed/timeout", 0)
	}
	candidates := make([]*Task, 0)
	for _, t := range s.m.List() {
		id, _ := strconv.ParseInt(t.ID, 10, 64)
		if mcpTaskDeniedMessage(tok, id) != "" {
			continue
		}
		if status != "" && s.resolvedTaskStatus(t) != status {
			continue
		}
		candidates = append(candidates, t)
		if len(candidates) >= limit {
			break
		}
	}
	updatedMap, err := s.mcpTaskUpdatedAt(candidates)
	if err != nil {
		return mcpErrorOutcome("读取任务更新时间失败："+err.Error(), 0)
	}
	rows := make([]map[string]any, 0, len(candidates))
	for _, t := range candidates {
		id, _ := strconv.ParseInt(t.ID, 10, 64)
		lifecycle := t.lifecycleSnapshot()
		created := time.Unix(t.CreatedAt, 0)
		updated := created
		if got, ok := updatedMap[id]; ok {
			updated = got
		}
		rows = append(rows, map[string]any{
			"id":          t.ID,
			"name":        lifecycle.Name,
			"description": t.Description,
			"goal":        t.Goal,
			"status":      s.resolvedTaskStatus(t),
			"created_at":  created.UTC().Format(time.RFC3339),
			"updated_at":  updated.UTC().Format(time.RFC3339),
		})
	}
	return mcpJSONOutcome(rows, 0)
}

func (s *Server) mcpGetTask(tok *db.MCPToken, args map[string]any) mcpToolOutcome {
	id, idStr, err := mcpTaskIDArg(args, "task_id")
	if err != nil {
		return mcpErrorOutcome(err.Error(), 0)
	}
	if msg := mcpTaskDeniedMessage(tok, id); msg != "" {
		return mcpDeniedOutcome(msg, id)
	}
	t, ok := s.m.Task(idStr)
	if !ok {
		return mcpErrorOutcome("任务不存在："+idStr, id)
	}
	status := s.resolvedTaskStatus(t)
	dto := taskDTO(t, status)
	created := time.Unix(t.CreatedAt, 0)
	updated := created
	if updatedMap, err := s.mcpTaskUpdatedAt([]*Task{t}); err == nil {
		if got, ok := updatedMap[id]; ok {
			updated = got
		}
	}
	findings := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	if metrics, err := s.m.pg.TaskListMetricsAll(); err == nil {
		if metric, ok := metrics[t.ExpID]; ok {
			findings["critical"] = metric.Findings.Critical
			findings["high"] = metric.Findings.High
			findings["medium"] = metric.Findings.Medium
			findings["low"] = metric.Findings.Low
		}
	}
	out := map[string]any{
		"id":                  t.ID,
		"name":                dto.Name,
		"description":         dto.Description,
		"goal":                dto.Goal,
		"status":              dto.Status,
		"created_at":          created.UTC().Format(time.RFC3339),
		"updated_at":          updated.UTC().Format(time.RFC3339),
		"paused":              dto.Paused,
		"queued":              dto.Queued,
		"engagement_type":     dto.EngagementType,
		"read_only":           dto.ReadOnly,
		"read_only_reason":    dto.ReadOnlyReason,
		"goals_total":         dto.GoalsTotal,
		"goals_met":           dto.GoalsMet,
		"goal_status":         dto.GoalStatus,
		"verified_deliveries": dto.VerifiedDeliveries,
		"in_flight":           dto.InFlight,
		"findings":            findings,
		"last_activity_unix":  dto.LastActivity,
	}
	if dto.CompletedAt != "" {
		out["completed_at"] = dto.CompletedAt
	}
	return mcpJSONOutcome(out, id)
}

func (s *Server) mcpListFindings(tok *db.MCPToken, args map[string]any) mcpToolOutcome {
	id, idStr, err := mcpTaskIDArg(args, "task_id")
	if err != nil {
		return mcpErrorOutcome(err.Error(), 0)
	}
	if msg := mcpTaskDeniedMessage(tok, id); msg != "" {
		return mcpDeniedOutcome(msg, id)
	}
	if _, ok := s.m.Task(idStr); !ok {
		return mcpErrorOutcome("任务不存在："+idStr, id)
	}
	limit, provided, err := mcpIntArg(args, "limit")
	if err != nil {
		return mcpErrorOutcome(err.Error(), id)
	}
	if !provided || limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	status, err := mcpOptionalStringArg(args, "status")
	if err != nil {
		return mcpErrorOutcome(err.Error(), id)
	}
	if status != "" && !db.ValidFindingStatus(status) {
		return mcpErrorOutcome("status 无效："+status, id)
	}
	severity, err := mcpOptionalStringArg(args, "severity")
	if err != nil {
		return mcpErrorOutcome(err.Error(), id)
	}
	if severity != "" && !db.ValidSeverity(severity) {
		return mcpErrorOutcome("severity 无效：可选 critical/high/medium/low", id)
	}
	findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{
		TaskID: idStr, Status: status, Severity: severity,
	}, 1, limit)
	if err != nil {
		return mcpErrorOutcome("读取发现失败："+err.Error(), id)
	}
	rows := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		rows = append(rows, map[string]any{
			"id":           f.ID,
			"task_id":      idStr,
			"name":         f.Name,
			"vulnclass":    f.VulnClass,
			"severity":     f.Severity,
			"status":       f.Status,
			"triage_state": f.TriageState,
			"summary":      f.Summary,
		})
	}
	return mcpJSONOutcome(rows, id)
}

type mcpCreateTaskArgs struct {
	Name                 string            `json:"name"`
	Description          string            `json:"description"`
	Goal                 string            `json:"goal"`
	EngagementType       db.EngagementType `json:"engagement_type"`
	AuthorizedCIDRs      []string          `json:"authorized_cidrs"`
	TimeoutSeconds       int               `json:"timeout_seconds"`
	PlanHeartbeatSeconds int               `json:"plan_heartbeat_seconds"`
	CoverageEnabled      *bool             `json:"coverage_enabled"`
	SeedFirstIntent      *bool             `json:"seed_first_intent"`
	AutoPivotScope       *bool             `json:"auto_pivot_scope"`
}

func (s *Server) mcpCreateTask(tok *db.MCPToken, args map[string]any) mcpToolOutcome {
	raw, err := json.Marshal(args)
	if err != nil {
		return mcpErrorOutcome("参数格式错误："+err.Error(), 0)
	}
	var in mcpCreateTaskArgs
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		return mcpErrorOutcome("参数无效："+err.Error(), 0)
	}
	if strings.TrimSpace(in.Description) == "" {
		return mcpErrorOutcome("description 不能为空", 0)
	}
	if strings.TrimSpace(in.Goal) == "" {
		return mcpErrorOutcome("goal 不能为空", 0)
	}
	if strings.TrimSpace(string(in.EngagementType)) == "" {
		return mcpErrorOutcome("engagement_type 必须明确选择", 0)
	}
	reservation, ok := s.mcpCreateLimiter.reserve(tok.ID)
	if !ok {
		msg := fmt.Sprintf("创建任务过于频繁：每个令牌每分钟最多 %d 个", mcpCreateLimitPerMin)
		return mcpToolOutcome{
			Text: msg, IsError: true, Allowed: false, Status: "rate_limited", ErrText: msg,
		}
	}
	req := createTaskReq{
		Name:                 in.Name,
		Description:          in.Description,
		Goal:                 in.Goal,
		EngagementType:       in.EngagementType,
		AuthorizedCIDRs:      in.AuthorizedCIDRs,
		TimeoutSeconds:       in.TimeoutSeconds,
		PlanHeartbeatSeconds: in.PlanHeartbeatSeconds,
		CoverageEnabled:      in.CoverageEnabled,
		SeedFirstIntent:      in.SeedFirstIntent,
		AutoPivotScope:       in.AutoPivotScope,
	}
	t, _, msg := s.createTaskFromReq(req)
	if msg != "" {
		s.mcpCreateLimiter.release(tok.ID, reservation)
		return mcpErrorOutcome(msg, 0)
	}
	newID, _ := strconv.ParseInt(t.ID, 10, 64)
	return mcpJSONOutcome(map[string]any{
		"id":     t.ID,
		"status": s.resolvedTaskStatus(t),
	}, newID)
}

func (s *Server) mcpTaskControl(tok *db.MCPToken, args map[string]any, action string) mcpToolOutcome {
	id, idStr, err := mcpTaskIDArg(args, "task_id")
	if err != nil {
		return mcpErrorOutcome(err.Error(), 0)
	}
	if msg := mcpTaskDeniedMessage(tok, id); msg != "" {
		return mcpDeniedOutcome(msg, id)
	}
	t, ok := s.m.Task(idStr)
	if !ok {
		return mcpErrorOutcome("任务不存在："+idStr, id)
	}
	result, err := s.applyTaskControl(t, action)
	if err != nil {
		prefix := "暂停任务失败："
		if action == "resume" {
			prefix = "恢复任务失败："
		}
		return mcpErrorOutcome(prefix+err.Error(), id)
	}
	return mcpJSONOutcome(result, id)
}

func (s *Server) mcpAddTaskHint(ctx context.Context, tok *db.MCPToken, args map[string]any) mcpToolOutcome {
	id, idStr, err := mcpTaskIDArg(args, "task_id")
	if err != nil {
		return mcpErrorOutcome(err.Error(), 0)
	}
	if msg := mcpTaskDeniedMessage(tok, id); msg != "" {
		return mcpDeniedOutcome(msg, id)
	}
	if _, ok := s.m.Task(idStr); !ok {
		return mcpErrorOutcome("任务不存在："+idStr, id)
	}
	rawText, hasText := args["text"]
	text, ok := rawText.(string)
	if !hasText || !ok || strings.TrimSpace(text) == "" {
		return mcpErrorOutcome("text 不能为空", id)
	}
	normalized := map[string]any{"task_id": idStr, "text": text}
	for key, value := range args {
		if key == "task_id" || key == "text" {
			continue
		}
		if key != "traffic_refs" && key != "asset_ids" {
			return mcpErrorOutcome("不支持的参数："+key, id)
		}
		normalized[key] = value
	}
	inner, err := json.Marshal(normalized)
	if err != nil {
		return mcpErrorOutcome("参数格式错误："+err.Error(), id)
	}
	result, err := s.delegateToTask(ctx, inner, (*agent.ToolSet).AddHintTool)
	if err != nil {
		return mcpErrorOutcome("添加任务提示失败："+err.Error(), id)
	}
	textOut := result.Flatten()
	if result.IsError {
		return mcpErrorOutcome(textOut, id)
	}
	return mcpOKOutcome(textOut, id)
}
