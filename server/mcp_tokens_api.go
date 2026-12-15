package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const maxMCPTokenBodyBytes = 64 << 10

type mcpTokenCreateReq struct {
	Name           string   `json:"name"`
	Scopes         []string `json:"scopes"`
	AllowedTaskIDs []int64  `json:"allowed_task_ids"`
	AllowedCIDRs   []string `json:"allowed_cidrs"`
	ExpiresAt      *string  `json:"expires_at"`
}

// GET /api/mcp-tokens — 列出令牌元数据，绝不返回明文或 hash。
func (s *Server) mcpTokenList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tokens, err := pg.ListMCPTokens()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tokens == nil {
		tokens = []*db.MCPToken{}
	}
	writeJSON(w, 200, map[string]any{"tokens": tokens})
}

// POST /api/mcp-tokens — 创建令牌，明文只在本次响应返回。
func (s *Server) mcpTokenCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMCPTokenBodyBytes)
	var req mcpTokenCreateReq
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
			return
		}
		writeErr(w, 400, "请求格式错误："+err.Error())
		return
	}
	if len(req.Scopes) == 0 {
		req.Scopes = []string{db.MCPScopeRead}
	}
	var expiresAt *time.Time
	if req.ExpiresAt != nil && strings.TrimSpace(*req.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*req.ExpiresAt))
		if err != nil {
			writeErr(w, 400, "expires_at 必须为 RFC3339 时间")
			return
		}
		expiresAt = &parsed
	}
	operator := auditOperator(r, "console")
	plaintext, tok, err := pg.CreateMCPToken(req.Name, req.Scopes, req.AllowedTaskIDs, req.AllowedCIDRs, expiresAt, operator)
	if err != nil {
		if errors.Is(err, db.ErrMCPTokenInvalid) {
			writeErr(w, 400, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	// 审计摘要只包含令牌元数据，不记录明文。
	log.Printf("[mcp-token] %s 创建 MCP 令牌 #%d «%s» scopes=%v allowed_task_ids=%v allowed_cidrs=%v",
		operator, tok.ID, tok.Name, tok.Scopes, tok.AllowedTaskIDs, tok.AllowedCIDRs)
	writeJSON(w, http.StatusCreated, struct {
		*db.MCPToken
		Token string `json:"token"`
	}{MCPToken: tok, Token: plaintext})
}

// DELETE /api/mcp-tokens/{id} 与 POST /api/mcp-tokens/{id}/revoke — 幂等吊销令牌。
func (s *Server) mcpTokenRevoke(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "令牌 id 无效")
		return
	}
	tok, err := pg.RevokeMCPToken(id)
	if err != nil {
		if errors.Is(err, db.ErrMCPTokenNotFound) {
			writeErr(w, 404, "MCP 令牌不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	operator := auditOperator(r, "console")
	log.Printf("[mcp-token] %s 吊销 MCP 令牌 #%d «%s»", operator, tok.ID, tok.Name)
	writeJSON(w, 200, tok)
}
