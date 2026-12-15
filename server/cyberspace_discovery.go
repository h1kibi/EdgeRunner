package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// 被动空间测绘：通过外部 CyberMap 服务检索，EdgeRunner 只保留任务范围判定、
// 候选准入和审查。
//
// 这里没有任何扫描、资产写入或意图创建路径。候选状态变化只修改候选表自身；
// 资产写入与执行权限仍由既有资产接口和出站门禁决定。

var (
	errCyberspaceNotConfigured  = errors.New("CyberMap 未配置")
	errCyberspaceTimeout        = errors.New("CyberMap 请求超时")
	errCyberspaceRateLimited    = errors.New("CyberMap 返回限流（rate_limited）")
	errCyberspaceQuotaExhausted = errors.New("CyberMap 额度已耗尽（quota_exhausted）")
	errCyberspaceUnauthorized   = errors.New("CyberMap 认证失败或无权访问")
	errCyberspaceInvalidQuery   = errors.New("CyberMap 查询无效")
	errCyberspaceNetwork        = errors.New("CyberMap 网络请求失败")
	errCyberspaceBadResponse    = errors.New("CyberMap 返回格式错误")
	errCyberspaceProviderFail   = errors.New("CyberMap 请求失败")
)

const (
	cyberspaceMaxQueryBytes      = 2048
	cyberspaceMaxBodyBytes       = 64 << 10
	cyberspaceMaxPageSize        = 100
	cyberspaceMaxResults         = 100
	cyberspaceMaxPage            = 1000
	cyberspaceMaxService         = 500
	cyberspaceMaxResponseBytes   = 4 << 20
	cyberspaceMaxErrorBytes      = 300
	cyberspaceMaxProviderIDRunes = 128
)

const cyberMapNotConfiguredHint = "，请在「边缘行者 → CyberMap」Agent 配置页填写服务地址与 Token 并保存（无需重启）；也可在 config.json 的 cybermap.base_url 与 cybermap.token 配置（或设置环境变量 CYBERMAP_BASE_URL、CYBERMAP_SERVICE_TOKEN）后重试"

// cyberspaceInputError keeps the user-facing validation message while still
// matching errCyberspaceInvalidQuery for HTTP/tool classification.
type cyberspaceInputError struct{ msg string }

func (e *cyberspaceInputError) Error() string { return e.msg }
func (e *cyberspaceInputError) Unwrap() error { return errCyberspaceInvalidQuery }

func cyberspaceInputErrorf(format string, args ...any) error {
	return &cyberspaceInputError{msg: fmt.Sprintf(format, args...)}
}

// CyberMap 2.0.1 REST paths per engine.
var cyberspaceEnginePaths = map[string]string{
	"fofa":      "/v1/search",
	"shodan":    "/v1/shodan/search",
	"hunter":    "/v1/hunter/search",
	"daydaymap": "/v1/daydaymap/search",
	"censys":    "/v1/censys/search",
}

// Fields each engine can actually return, aligned with CyberMap's unified
// field vocabulary and DEFAULT_OUTPUT_FIELDS.
var cyberspaceEngineFields = map[string][]string{
	"fofa":      {"host", "protocol", "ip", "port", "title", "domain", "country", "server", "org", "asn", "cert", "icp", "cname", "lastupdatetime"},
	"shodan":    {"host", "ip", "port", "protocol", "title", "domain", "hostnames", "country", "server", "org", "asn", "timestamp", "ssl_cn", "isp", "product", "version"},
	"hunter":    {"host", "ip", "port", "protocol", "title", "domain", "country", "server", "org", "timestamp", "ssl_cn", "cert_sha256", "icp", "isp", "product", "version"},
	"daydaymap": {"host", "ip", "port", "protocol", "title", "hostnames", "country", "org", "asn", "server", "timestamp", "cert", "ssl_cn", "icp_reg_name", "isp", "product"},
	"censys":    {"host", "ip", "port", "protocol", "title", "domain", "hostnames", "country", "org", "asn", "timestamp", "server", "isp", "product", "version", "ssl_cn"},
}

// FOFA accounts without professional membership reject cname/lastupdatetime.
// Retry once with base fields when the service reports a field-permission error.
var cyberspaceEngineFieldFallback = map[string][]string{
	"fofa": {"host", "protocol", "ip", "port", "title", "domain", "country", "server", "org", "asn", "cert", "icp"},
}

var cyberspaceEngineOrder = []string{"fofa", "shodan", "hunter", "daydaymap", "censys"}

func validCyberspaceProvider(provider string) bool {
	_, ok := cyberspaceEnginePaths[provider]
	return ok
}

type cyberspaceSearchRequest struct {
	Provider string `json:"provider"`
	Engine   string `json:"engine"`
	Query    string `json:"query"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

type cyberspaceDraft struct {
	Source            string
	Target            string
	Kind              string
	Hostname          string
	RootDomain        string
	IP                string
	Port              *int
	Service           string
	OwnershipEvidence map[string]any
	DNSEvidence       map[string]any
	ProviderUpdatedAt *time.Time
	CDN               bool
	CNAMEs            []string
	Status            string
	Reason            string
}

// cyberspaceSearchSource carries only the explicit, sanitized provider trace
// identifiers extracted from the CyberMap response metadata.
type cyberspaceSearchSource struct {
	ProviderJobID     string
	ProviderRequestID string
}

type cyberspaceSearchOutcome struct {
	Provider     string
	Query        string
	QueryID      int64
	Source       cyberspaceSearchSource
	Drafts       []cyberspaceDraft
	Fetched      int
	Candidates   []db.TaskCyberspaceCandidate
	AutoAccepted int
	Pending      int
}

type cyberspaceScopeIndex struct {
	roots    map[string]bool
	domains  map[string]bool
	ips      map[string]bool
	networks []*net.IPNet
}

type cyberMapSearchPayload struct {
	Query  string   `json:"query"`
	Fields []string `json:"fields"`
	Size   int      `json:"size"`
	Page   int      `json:"page"`
	Full   bool     `json:"full"`
}

type cyberMapAssetRecord struct {
	Values map[string]any `json:"values"`
}

type cyberMapSearchPage struct {
	Records    []cyberMapAssetRecord `json:"records"`
	Fields     []string              `json:"fields"`
	Total      *int                  `json:"total"`
	NextCursor *string               `json:"next_cursor"`
	Page       *int                  `json:"page"`
	Consumed   any                   `json:"consumed"`
	Query      string                `json:"query"`
	Metadata   map[string]any        `json:"metadata"`
}

func providerLabel(provider string) string {
	switch provider {
	case "fofa":
		return "FOFA"
	case "shodan":
		return "Shodan"
	case "hunter":
		return "Hunter"
	case "daydaymap":
		return "DayDayMap"
	case "censys":
		return "Censys"
	}
	return provider
}

func (s *Server) cyberMapConfigured() bool {
	cfg := s.cyberMapSettingsSnapshot()
	return strings.TrimSpace(cfg.BaseURL) != "" && strings.TrimSpace(cfg.Token) != ""
}

func (s *Server) cyberMapTimeout() time.Duration {
	cfg := s.cyberMapSettingsSnapshot()
	if cfg.Timeout <= 0 {
		return 20 * time.Second
	}
	return cfg.Timeout
}

// ---------- GET /api/tasks/{id}/cyberspace/status ----------

func (s *Server) cyberspaceStatus(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	configured := s.cyberMapConfigured()
	baseURL := strings.TrimSpace(s.cyberMapSettingsSnapshot().BaseURL)
	providers := make(map[string]any, len(cyberspaceEngineOrder))
	for _, engine := range cyberspaceEngineOrder {
		providers[engine] = map[string]any{
			"configured": configured,
			"base_url":   baseURL,
		}
	}
	payload := map[string]any{
		"configured": configured,
		"base_url":   baseURL,
		"providers":  providers,
	}
	if pg := s.m.pg; pg != nil {
		if taskID, err := parseTaskID(task.ID); err == nil {
			if usage, err := pg.TaskCyberspaceUsage(taskID); err == nil {
				payload["usage"] = usage
			}
			if recent, err := pg.ListTaskCyberspaceQueries(taskID, 20); err == nil {
				payload["recent_queries"] = recent
			}
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

// ---------- POST /api/tasks/{id}/cyberspace/search ----------

func (s *Server) cyberspaceSearch(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, cyberspaceMaxBodyBytes)
	var req cyberspaceSearchRequest
	if err := decode(r, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return
	}
	outcome, err := s.executeCyberspaceSearch(r.Context(), pg, taskID, req)
	if err != nil {
		s.writeCyberspaceSearchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":            outcome.Provider,
		"query":               outcome.Query,
		"query_id":            outcome.QueryID,
		"provider_job_id":     outcome.Source.ProviderJobID,
		"provider_request_id": outcome.Source.ProviderRequestID,
		"fetched":             outcome.Fetched,
		"saved":               len(outcome.Candidates),
		"auto_accepted":       outcome.AutoAccepted,
		"pending":             outcome.Pending,
		"candidates":          outcome.Candidates,
		"usage":               cyberspaceUsage(pg, taskID),
	})
}

// executeCyberspaceSearch is the shared search path for the HTTP API and the
// cybermap_search host tool: validate, query CyberMap, record the query audit,
// and upsert candidates linked to that query and provider job.
func (s *Server) executeCyberspaceSearch(ctx context.Context, pg *db.DB, taskID int64, req cyberspaceSearchRequest) (*cyberspaceSearchOutcome, error) {
	if pg == nil {
		return nil, errors.New("数据库不可用")
	}
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" {
		provider = strings.ToLower(strings.TrimSpace(req.Engine))
	}
	if !validCyberspaceProvider(provider) {
		return nil, cyberspaceInputErrorf("provider 必须是 fofa、shodan、hunter、daydaymap 或 censys")
	}
	query, err := normalizeCyberspaceQuery(req.Query)
	if err != nil {
		return nil, cyberspaceInputErrorf("%s", err.Error())
	}
	if req.Page <= 0 {
		req.Page = 1
	}
	if req.Page > cyberspaceMaxPage {
		return nil, cyberspaceInputErrorf("page 不能超过 %d", cyberspaceMaxPage)
	}
	if req.PageSize <= 0 {
		req.PageSize = 20
	}
	if req.PageSize > cyberspaceMaxPageSize {
		req.PageSize = cyberspaceMaxPageSize
	}
	if !s.cyberMapConfigured() {
		return nil, fmt.Errorf("%w%s", errCyberspaceNotConfigured, cyberMapNotConfiguredHint)
	}

	scope, err := pg.TaskCyberspaceScope(taskID)
	if err != nil {
		return nil, fmt.Errorf("读取任务范围失败：%w", err)
	}
	scopeIndex := buildCyberspaceScopeIndex(scope)
	if query == "" {
		query = defaultCyberspaceQuery(provider, scope)
		if query == "" {
			if provider == "censys" {
				return nil, cyberspaceInputErrorf(`任务范围中没有可用的 IP；Censys 仅支持按 IP 查询，请在查询中输入 IP（例如 ip="1.2.3.4"）`)
			}
			return nil, cyberspaceInputErrorf("任务没有可用于检索的范围，请输入根域或查询")
		}
	}
	if provider == "censys" {
		if _, ok := parseCensysEntityIP(query); !ok {
			return nil, cyberspaceInputErrorf(`Censys 仅支持按 IP 的实体查询，请输入 IP（例如 ip="1.2.3.4"）`)
		}
	}

	cfg := s.cyberMapSettingsSnapshot()
	timeout := s.cyberMapTimeout()
	searchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := time.Now()
	fetched, err := searchCyberMapWithSource(searchCtx, cfg, provider, query, req.Page, req.PageSize)
	queryStatus := "success"
	resultCount := 0
	if err != nil {
		switch {
		case errors.Is(err, errCyberspaceTimeout):
			queryStatus = "timeout"
		case errors.Is(err, errCyberspaceRateLimited):
			queryStatus = "rate_limited"
		case errors.Is(err, errCyberspaceQuotaExhausted):
			queryStatus = "quota_exhausted"
		default:
			queryStatus = "error"
		}
	} else {
		resultCount = len(fetched.Drafts)
	}
	recordErr := ""
	if err != nil {
		recordErr = cyberMapSanitize(err.Error(), cfg.Token)
	}
	var source cyberspaceSearchSource
	if err == nil {
		source = fetched.Source
	}
	// Usage is forensic bookkeeping; a logging failure must not hide the actual
	// service error or results.
	queryID, _ := pg.RecordTaskCyberspaceQueryReturningID(context.Background(), db.TaskCyberspaceQuery{
		TaskID: taskID, Provider: provider, Query: query, Page: req.Page, PageSize: req.PageSize,
		Status: queryStatus, ResultCount: resultCount, DurationMS: time.Since(started).Milliseconds(),
		Error: recordErr, ProviderJobID: source.ProviderJobID, ProviderRequestID: source.ProviderRequestID,
	})
	if err != nil {
		return nil, err
	}

	outcome := &cyberspaceSearchOutcome{
		Provider: provider, Query: query, QueryID: queryID, Source: source,
		Fetched: len(fetched.Drafts), Candidates: make([]db.TaskCyberspaceCandidate, 0, len(fetched.Drafts)),
	}
	for _, draft := range fetched.Drafts {
		decideCyberspaceCandidate(&draft, scopeIndex)
		input := db.TaskCyberspaceCandidateInput{
			TaskID:            taskID,
			Source:            draft.Source,
			Target:            draft.Target,
			Kind:              draft.Kind,
			RootDomain:        draft.RootDomain,
			IP:                draft.IP,
			Port:              draft.Port,
			Service:           draft.Service,
			OwnershipEvidence: draft.OwnershipEvidence,
			DNSEvidence:       draft.DNSEvidence,
			ProviderUpdatedAt: draft.ProviderUpdatedAt,
			Status:            draft.Status,
			Reason:            draft.Reason,
			QueryID:           queryID,
			ProviderJobID:     source.ProviderJobID,
		}
		saved, err := pg.UpsertTaskCyberspaceCandidate(input)
		if err != nil {
			return nil, fmt.Errorf("保存候选失败：%w", err)
		}
		outcome.Candidates = append(outcome.Candidates, *saved)
		switch saved.Status {
		case "auto_accepted":
			outcome.AutoAccepted++
		case "pending":
			outcome.Pending++
		}
	}
	return outcome, nil
}

func (s *Server) writeCyberspaceSearchError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errCyberspaceNotConfigured), errors.Is(err, errCyberspaceInvalidQuery):
		writeErr(w, http.StatusBadRequest, cyberMapSanitize(err.Error(), s.cyberMapToken()))
	case errors.Is(err, errCyberspaceTimeout), errors.Is(err, errCyberspaceRateLimited),
		errors.Is(err, errCyberspaceQuotaExhausted), errors.Is(err, errCyberspaceUnauthorized),
		errors.Is(err, errCyberspaceBadResponse), errors.Is(err, errCyberspaceNetwork),
		errors.Is(err, errCyberspaceProviderFail):
		s.writeCyberspaceProviderError(w, err)
	default:
		writeErr(w, http.StatusInternalServerError, cyberMapSanitize(err.Error(), s.cyberMapToken()))
	}
}

func cyberspaceUsage(pg *db.DB, taskID int64) db.TaskCyberspaceUsage {
	usage, _ := pg.TaskCyberspaceUsage(taskID)
	return usage
}

func (s *Server) writeCyberspaceProviderError(w http.ResponseWriter, err error) {
	message := cyberMapSanitize(err.Error(), s.cyberMapToken())
	switch {
	case errors.Is(err, errCyberspaceNotConfigured):
		writeErr(w, http.StatusBadRequest, message)
	case errors.Is(err, errCyberspaceInvalidQuery):
		writeErr(w, http.StatusBadRequest, message)
	case errors.Is(err, errCyberspaceTimeout):
		writeErr(w, http.StatusGatewayTimeout, message+"；本次候选拉取失败，任务继续运行")
	case errors.Is(err, errCyberspaceRateLimited):
		writeErr(w, http.StatusTooManyRequests, message+"；本次候选拉取失败，任务继续运行")
	case errors.Is(err, errCyberspaceQuotaExhausted):
		writeErr(w, http.StatusPaymentRequired, message+"；本次候选拉取失败，任务继续运行")
	case errors.Is(err, errCyberspaceUnauthorized):
		writeErr(w, http.StatusBadGateway, message+"；本次候选拉取失败，任务继续运行")
	case errors.Is(err, errCyberspaceBadResponse):
		writeErr(w, http.StatusBadGateway, message+"；本次候选拉取失败，任务继续运行")
	case errors.Is(err, errCyberspaceNetwork):
		writeErr(w, http.StatusBadGateway, message+"；本次候选拉取失败，任务继续运行")
	default:
		writeErr(w, http.StatusBadGateway, message+"；本次候选拉取失败，任务继续运行")
	}
}

// ---------- GET /api/tasks/{id}/cyberspace/candidates ----------

func (s *Server) cyberspaceListCandidates(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	page := queryInt(r, "page", 1)
	pageSize := queryInt(r, "page_size", 20)
	result, err := pg.ListTaskCyberspaceCandidates(taskID, status, page, pageSize)
	if err != nil {
		if errors.Is(err, db.ErrTaskCyberspaceCandidateInvalid) {
			writeErr(w, http.StatusBadRequest, "status 必须是 pending、auto_accepted、approved 或 rejected")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// ---------- POST approve / reject ----------

type cyberspaceDecisionRequest struct {
	Reason   string `json:"reason"`
	Operator string `json:"operator"`
}

func (s *Server) cyberspaceApproveCandidate(w http.ResponseWriter, r *http.Request) {
	s.cyberspaceDecideCandidate(w, r, "approved")
}

func (s *Server) cyberspaceRejectCandidate(w http.ResponseWriter, r *http.Request) {
	s.cyberspaceDecideCandidate(w, r, "rejected")
}

func (s *Server) cyberspaceDecideCandidate(w http.ResponseWriter, r *http.Request, status string) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return
	}
	candidateID, ok := pathInt(r, "candidate_id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad candidate id")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, cyberspaceMaxBodyBytes)
	var req cyberspaceDecisionRequest
	if err := decode(r, &req); err != nil && !errors.Is(err, io.EOF) {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if status == "rejected" && reason == "" {
		writeErr(w, http.StatusBadRequest, "拒绝候选必须填写原因")
		return
	}
	operator := strings.TrimSpace(req.Operator)
	if operator == "" {
		operator = "console"
	}
	record := "操作者：" + operator
	if reason != "" {
		record += "；原因：" + reason
	}
	candidate, err := pg.SetTaskCyberspaceCandidateStatus(taskID, candidateID, status, record)
	if err != nil {
		if errors.Is(err, db.ErrTaskCyberspaceCandidateNotFound) {
			writeErr(w, http.StatusNotFound, "candidate not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, candidate)
}

// ---------- CyberMap REST client ----------

func searchCyberMap(ctx context.Context, settings config.CyberMapSettings, provider, query string, page, pageSize int) ([]cyberspaceDraft, error) {
	outcome, err := searchCyberMapWithSource(ctx, settings, provider, query, page, pageSize)
	return outcome.Drafts, err
}

func searchCyberMapWithSource(ctx context.Context, settings config.CyberMapSettings, provider, query string, page, pageSize int) (cyberspaceSearchOutcome, error) {
	path, ok := cyberspaceEnginePaths[provider]
	if !ok {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: 未知引擎 %s", errCyberspaceInvalidQuery, provider)
	}
	baseURL := strings.TrimSpace(settings.BaseURL)
	token := strings.TrimSpace(settings.Token)
	if baseURL == "" || token == "" {
		return cyberspaceSearchOutcome{}, errCyberspaceNotConfigured
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: 查询条件不能为空", errCyberspaceInvalidQuery)
	}
	if len(query) > cyberspaceMaxQueryBytes {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: 查询条件不能超过 %d 字节", errCyberspaceInvalidQuery, cyberspaceMaxQueryBytes)
	}
	if page < 1 {
		page = 1
	}
	if page > cyberspaceMaxPage {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: page 不能超过 %d", errCyberspaceInvalidQuery, cyberspaceMaxPage)
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > cyberspaceMaxPageSize {
		pageSize = cyberspaceMaxPageSize
	}
	if provider == "censys" {
		if _, ok := parseCensysEntityIP(query); !ok {
			return cyberspaceSearchOutcome{}, fmt.Errorf(`%w: Censys 仅支持按 IP 的实体查询，请输入 IP（例如 ip="1.2.3.4"）`, errCyberspaceInvalidQuery)
		}
	}
	fields := cyberspaceEngineFields[provider]
	if len(fields) == 0 {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: %s 缺少默认返回字段", errCyberspaceProviderFail, providerLabel(provider))
	}
	outcome, err := fetchCyberMapSearch(ctx, settings, path, provider, query, fields, page, pageSize)
	if err != nil {
		if fallback := cyberspaceEngineFieldFallback[provider]; len(fallback) > 0 && cyberMapFieldPermissionError(err) {
			outcome, err = fetchCyberMapSearch(ctx, settings, path, provider, query, fallback, page, pageSize)
		}
	}
	return outcome, err
}

func cyberMapFieldPermissionError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	return (strings.Contains(msg, "字段") && (strings.Contains(msg, "权限") || strings.Contains(msg, "无法返回"))) ||
		strings.Contains(lower, "field permission") || strings.Contains(lower, "unknown field")
}

func fetchCyberMapSearch(ctx context.Context, settings config.CyberMapSettings, path, provider, query string, fields []string, page, pageSize int) (cyberspaceSearchOutcome, error) {
	token := strings.TrimSpace(settings.Token)
	body, err := json.Marshal(cyberMapSearchPayload{
		Query: query, Fields: fields, Size: pageSize, Page: page, Full: false,
	})
	if err != nil {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: 请求编码失败", errCyberspaceProviderFail)
	}
	target := strings.TrimRight(strings.TrimSpace(settings.BaseURL), "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(string(body)))
	if err != nil {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: %v", errCyberspaceNetwork, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "EdgeRunner-CyberMap")

	timeout := settings.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	res, err := client.Do(req)
	if err != nil {
		return cyberspaceSearchOutcome{}, cyberspaceTransportError(err)
	}
	defer res.Body.Close()

	raw, err := readCyberspaceBody(res.Body)
	if err != nil {
		return cyberspaceSearchOutcome{}, err
	}
	if res.StatusCode != http.StatusOK {
		return cyberspaceSearchOutcome{}, cyberMapStatusError(res.StatusCode, raw, token)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: CyberMap 返回了非 JSON 对象响应", errCyberspaceBadResponse)
	}
	var pageData cyberMapSearchPage
	if err := json.Unmarshal(raw, &pageData); err != nil {
		return cyberspaceSearchOutcome{}, fmt.Errorf("%w: %v", errCyberspaceBadResponse, err)
	}
	if len(pageData.Records) > cyberspaceMaxResults {
		pageData.Records = pageData.Records[:cyberspaceMaxResults]
	}
	if len(pageData.Records) > pageSize {
		pageData.Records = pageData.Records[:pageSize]
	}
	out := make([]cyberspaceDraft, 0, len(pageData.Records))
	for _, record := range pageData.Records {
		if draft, ok := cyberMapRecordDraft(provider, record.Values); ok {
			out = append(out, draft)
		}
	}
	return cyberspaceSearchOutcome{
		Provider: provider, Query: query,
		Source: cyberMapSearchSourceFromMetadata(pageData.Metadata, token),
		Drafts: out,
	}, nil
}

// cyberMapSearchSourceFromMetadata extracts only the explicit job/request
// identifiers from CyberMap response metadata. Unknown metadata is ignored.
func cyberMapSearchSourceFromMetadata(metadata map[string]any, token string) cyberspaceSearchSource {
	return cyberspaceSearchSource{
		ProviderJobID:     cyberMapMetadataIdentifier(metadata, token, "job_id", "jobid"),
		ProviderRequestID: cyberMapMetadataIdentifier(metadata, token, "request_id", "requestid"),
	}
}

func cyberMapMetadataIdentifier(metadata map[string]any, token string, keys ...string) string {
	for key, value := range metadata {
		for _, want := range keys {
			if strings.EqualFold(strings.TrimSpace(key), want) {
				return cleanCyberMapProviderIdentifier(cyberMapAnyString(value), token)
			}
		}
	}
	return ""
}

func cleanCyberMapProviderIdentifier(value, token string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if token = strings.TrimSpace(token); token != "" {
		out = strings.ReplaceAll(out, token, "[redacted]")
	}
	runes := []rune(out)
	if len(runes) > cyberspaceMaxProviderIDRunes {
		out = string(runes[:cyberspaceMaxProviderIDRunes])
	}
	return strings.TrimSpace(out)
}

func cyberspaceTransportError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errCyberspaceTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errCyberspaceTimeout
	}
	return fmt.Errorf("%w: %v", errCyberspaceNetwork, err)
}

func cyberMapStatusError(status int, body []byte, token string) error {
	code, message := cyberMapErrorInfo(body)
	detail := strings.TrimSpace(message)
	if code != "" {
		if detail != "" {
			detail = code + ": " + detail
		} else {
			detail = code
		}
	}
	if detail == "" {
		detail = fmt.Sprintf("HTTP %d", status)
	}
	detail = cyberMapSanitize(detail, token)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden || code == "auth_failed" || code == "permission_denied":
		return fmt.Errorf("%w: %s", errCyberspaceUnauthorized, detail)
	case status == http.StatusTooManyRequests || code == "rate_limited":
		return fmt.Errorf("%w: %s", errCyberspaceRateLimited, detail)
	case status == http.StatusPaymentRequired || code == "quota_exhausted":
		return fmt.Errorf("%w: %s", errCyberspaceQuotaExhausted, detail)
	case code == "invalid_query" || code == "unsupported":
		return fmt.Errorf("%w: %s", errCyberspaceInvalidQuery, detail)
	case code == "invalid_response":
		return fmt.Errorf("%w: %s", errCyberspaceBadResponse, detail)
	case code == "transport_error":
		return fmt.Errorf("%w: %s", errCyberspaceNetwork, detail)
	default:
		return fmt.Errorf("%w: HTTP %d %s", errCyberspaceProviderFail, status, detail)
	}
}

func cyberMapErrorInfo(body []byte) (code, message string) {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return "", cyberMapTruncate(strings.TrimSpace(string(body)))
	}
	if raw, ok := obj["error"]; ok {
		switch typed := raw.(type) {
		case map[string]any:
			code = cyberMapAnyString(typed["code"])
			message = cyberMapAnyString(typed["message"])
		case string:
			message = typed
		}
	}
	if message == "" {
		if detail, ok := obj["detail"]; ok {
			switch typed := detail.(type) {
			case string:
				message = typed
			default:
				if encoded, err := json.Marshal(typed); err == nil {
					message = string(encoded)
				}
			}
		}
	}
	if message == "" && code == "" && len(obj) > 0 {
		if encoded, err := json.Marshal(obj); err == nil {
			message = string(encoded)
		}
	}
	return code, cyberMapTruncate(message)
}

func cyberMapTruncate(value string) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) > cyberspaceMaxErrorBytes {
		return string(runes[:cyberspaceMaxErrorBytes])
	}
	return string(runes)
}

func cyberMapSanitize(value, token string) string {
	if token = strings.TrimSpace(token); token != "" {
		value = strings.ReplaceAll(value, token, "[redacted]")
	}
	return cyberMapTruncate(value)
}

func readCyberspaceBody(body io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, cyberspaceMaxResponseBytes+1))
	if err != nil {
		return nil, cyberspaceTransportError(err)
	}
	if len(raw) > cyberspaceMaxResponseBytes {
		return nil, fmt.Errorf("%w: 响应正文过大", errCyberspaceBadResponse)
	}
	return raw, nil
}

// ---------- CyberMap record mapping ----------

func cyberMapRecordDraft(provider string, values map[string]any) (cyberspaceDraft, bool) {
	if len(values) == 0 {
		return cyberspaceDraft{}, false
	}
	field := func(keys ...string) string {
		for _, key := range keys {
			if value := cyberMapAnyString(values[key]); value != "" {
				return value
			}
		}
		return ""
	}
	rawHost := field("host")
	hostname := cyberspaceHostname(rawHost)
	hostnames := splitCyberspaceCNAMEs(field("hostnames"))
	if hostname == "" && len(hostnames) > 0 {
		hostname = hostnames[0]
	}
	domainValue := db.DomainKey(field("domain"))
	if hostname == "" && domainValue != "" {
		hostname = domainValue
	}
	ip := field("ip")
	if hostname != "" && net.ParseIP(hostname) != nil {
		if ip == "" {
			ip = hostname
		}
		hostname = ""
	}
	target := hostname
	if target == "" {
		target = ip
	}
	if target == "" {
		return cyberspaceDraft{}, false
	}
	root := ""
	if hostname != "" {
		root, _ = db.RootDomain(hostname)
	}
	port := cyberMapPort(values["port"])
	protocol := field("protocol", "base_protocol")
	title := field("title")
	server := field("server")
	org := field("org", "as_org", "company")
	asn := field("asn")
	isp := field("isp")
	cert := field("cert", "ssl_cn", "certificate_subject")
	certSHA := field("cert_sha256")
	icp := field("icp", "icp_reg_name")
	product := field("product")
	version := field("version")
	updated := field("timestamp", "updated_at", "lastupdatetime", "update_time")
	cnames := splitCyberspaceCNAMEs(field("cname"))
	cdnSignals := cyberspaceCDNSignals(org, isp, asn, server, cert, product)
	ownership := map[string]any{
		"provider":           providerLabel(provider),
		"certificate":        cert,
		"certificate_sha256": certSHA,
		"asn":                asn,
		"org":                org,
		"isp":                isp,
		"icp":                icp,
		"server":             server,
		"protocol":           protocol,
		"product":            product,
		"version":            version,
		"domain":             domainValue,
		"hostnames":          hostnames,
	}
	dns := map[string]any{
		"domain":       hostname,
		"cdn":          len(cdnSignals) > 0,
		"cdn_signals":  cdnSignals,
		"cname":        cnames,
		"addresses":    []string{},
		"name_servers": []string{},
	}
	if ip != "" {
		dns["addresses"] = []string{ip}
	}
	if len(hostnames) > 0 {
		dns["hostnames"] = hostnames
	}
	return cyberspaceDraft{
		Source:            provider,
		Target:            target,
		Kind:              cyberspaceKind(hostname, port, len(cdnSignals) > 0),
		Hostname:          hostname,
		RootDomain:        root,
		IP:                ip,
		Port:              port,
		Service:           cyberspaceServiceSummary(title, protocol, server, product, version),
		OwnershipEvidence: pruneCyberspaceOwnership(ownership),
		DNSEvidence:       dns,
		ProviderUpdatedAt: parseCyberspaceTime(updated),
		CDN:               len(cdnSignals) > 0,
		CNAMEs:            cnames,
	}, true
}

func cyberMapAnyString(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) {
			return ""
		}
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case json.Number:
		return strings.TrimSpace(typed.String())
	case bool:
		if typed {
			return "true"
		}
		return ""
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			if text := cyberMapAnyString(item); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, ",")
	case []string:
		return strings.Join(typed, ",")
	default:
		return ""
	}
}

func cyberMapPort(value any) *int {
	switch typed := value.(type) {
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) {
			return nil
		}
		n := int(typed)
		if n <= 0 || n > 65535 {
			return nil
		}
		return &n
	case json.Number:
		return parseCyberspacePort(typed.String())
	case int:
		if typed <= 0 || typed > 65535 {
			return nil
		}
		return &typed
	case string:
		return parseCyberspacePort(typed)
	default:
		return nil
	}
}

func cyberspaceHostname(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
			return db.DomainKey(parsed.Hostname())
		}
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return db.DomainKey(host)
	}
	return db.DomainKey(strings.TrimRight(raw, "/"))
}

func parseCyberspacePort(value string) *int {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n <= 0 || n > 65535 {
		return nil
	}
	return &n
}

func splitCyberspaceCNAMEs(value string) []string {
	out := []string{}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		if part = db.DomainKey(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func cyberspaceKind(hostname string, port *int, cdn bool) string {
	if cdn {
		return "related_ip"
	}
	if hostname == "" {
		return "ip"
	}
	if port != nil {
		return "service"
	}
	return "subdomain"
}

var cyberspaceCDNTokens = []string{
	"cloudflare", "akamai", "fastly", "cloudfront", "edgesuite", "edgecast",
	"imperva", "incapsula", "sucuri", "stackpath", "bunnycdn", "bunny cdn",
	"alibaba cloud cdn", "aliyun cdn", "tencent cloud cdn", "wangsu", "chinacache",
}

func cyberspaceCDNSignals(values ...string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		lower := strings.ToLower(value)
		for _, token := range cyberspaceCDNTokens {
			if strings.Contains(lower, token) && !seen[token] {
				seen[token] = true
				out = append(out, token)
			}
		}
	}
	return out
}

func cyberspaceServiceSummary(parts ...string) string {
	seen := map[string]bool{}
	var out []string
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	service := strings.Join(out, " | ")
	runes := []rune(service)
	if len(runes) > cyberspaceMaxService {
		service = string(runes[:cyberspaceMaxService])
	}
	return service
}

func pruneCyberspaceOwnership(evidence map[string]any) map[string]any {
	out := make(map[string]any, len(evidence))
	for key, value := range evidence {
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) != "" {
				out[key] = typed
			}
		case []string:
			if len(typed) > 0 {
				out[key] = typed
			}
		default:
			if typed != nil {
				out[key] = typed
			}
		}
	}
	return out
}

func parseCyberspaceTime(value string) *time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			utc := parsed.UTC()
			return &utc
		}
	}
	return nil
}

// ---------- scope and disposition ----------

func buildCyberspaceScopeIndex(scope db.TaskCyberspaceScope) *cyberspaceScopeIndex {
	index := &cyberspaceScopeIndex{
		roots:   map[string]bool{},
		domains: map[string]bool{},
		ips:     map[string]bool{},
	}
	for _, root := range scope.Roots {
		if root = db.DomainKey(root); root != "" {
			index.roots[root] = true
		}
	}
	for _, domain := range scope.Domains {
		if domain = db.DomainKey(domain); domain != "" {
			index.domains[domain] = true
		}
	}
	for _, ip := range scope.IPs {
		if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
			index.ips[parsed.String()] = true
		}
	}
	for _, cidr := range scope.CIDRs {
		_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err == nil {
			index.networks = append(index.networks, network)
		}
	}
	return index
}

func (s *cyberspaceScopeIndex) rootKnown(root string) bool {
	if root == "" {
		return false
	}
	return s.roots[db.DomainKey(root)] || s.domains[db.DomainKey(root)]
}

func (s *cyberspaceScopeIndex) ipInScope(value string) bool {
	parsed := net.ParseIP(strings.TrimSpace(value))
	if parsed == nil {
		return false
	}
	if s.ips[parsed.String()] {
		return true
	}
	for _, network := range s.networks {
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

func decideCyberspaceCandidate(draft *cyberspaceDraft, scope *cyberspaceScopeIndex) {
	isIP := net.ParseIP(draft.Target) != nil
	if draft.Hostname != "" {
		draft.RootDomain, _ = db.RootDomain(draft.Hostname)
	}
	cnameCross := false
	for _, cname := range draft.CNAMEs {
		root, _ := db.RootDomain(cname)
		if root != "" && root != draft.RootDomain && !scope.rootKnown(root) {
			cnameCross = true
			break
		}
	}
	sameRoot := !isIP && draft.RootDomain != "" && scope.rootKnown(draft.RootDomain)
	dnsInScope := draft.IP != "" && scope.ipInScope(draft.IP)

	ownership := draft.OwnershipEvidence
	if ownership == nil {
		ownership = map[string]any{}
	}
	ownership["same_root"] = sameRoot
	ownership["in_scope_address"] = dnsInScope
	ownership["cname_cross_root"] = cnameCross
	ownership["cdn"] = draft.CDN
	draft.OwnershipEvidence = ownership

	switch {
	case draft.CDN:
		draft.Kind = "related_ip"
		draft.Status = "pending"
		draft.Reason = "CDN/WAF 关联地址，仅作为候选，未创建资产或意图"
	case isIP:
		draft.Kind = "ip"
		if scope.ipInScope(draft.Target) {
			draft.Status = "auto_accepted"
			draft.Reason = "直连地址位于任务范围；仅候选，未创建资产或意图"
		} else {
			draft.Status = "pending"
			draft.Reason = "地址不在任务范围，仅作为候选，未创建资产或意图"
		}
	case cnameCross:
		draft.Kind = "subdomain"
		draft.Status = "pending"
		draft.Reason = "CNAME 终点跨根域，仅作为候选，未创建资产或意图"
	case !sameRoot:
		draft.Kind = cyberspaceKind(draft.Hostname, draft.Port, false)
		draft.Status = "pending"
		draft.Reason = "跨根域或缺少归属证据，仅作为候选，未创建资产或意图"
	case dnsInScope:
		draft.Kind = cyberspaceKind(draft.Hostname, draft.Port, false)
		draft.Status = "auto_accepted"
		draft.Reason = "同根域且 DNS 证据位于任务范围；仅候选，未创建资产或意图"
	default:
		draft.Kind = cyberspaceKind(draft.Hostname, draft.Port, false)
		draft.Status = "pending"
		draft.Reason = "同根域但缺少位于任务范围的 DNS 证据，仅作为候选"
	}
}

func normalizeCyberspaceQuery(raw string) (string, error) {
	query := strings.TrimSpace(raw)
	if query == "" {
		return "", nil
	}
	if len(query) > cyberspaceMaxQueryBytes {
		return "", fmt.Errorf("查询条件不能超过 %d 字节", cyberspaceMaxQueryBytes)
	}
	for _, r := range query {
		if unicode.IsControl(r) {
			return "", errors.New("查询条件不能包含控制字符")
		}
	}
	return query, nil
}

// parseCensysEntityIP accepts Censys entity lookups (bare IP, ip="...",
// host.ip=...). Anything else cannot be served by the Censys engine.
func parseCensysEntityIP(query string) (string, bool) {
	trimmed := strings.TrimSpace(query)
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{"host.ip", "ip"} {
		if !strings.HasPrefix(lower, prefix) {
			continue
		}
		rest := strings.TrimSpace(trimmed[len(prefix):])
		if !strings.HasPrefix(rest, "=") {
			continue
		}
		rest = strings.TrimSpace(rest[1:])
		rest = strings.TrimSpace(strings.Trim(rest, `"'`))
		if parsed := net.ParseIP(rest); parsed != nil {
			return parsed.String(), true
		}
		return "", false
	}
	if parsed := net.ParseIP(strings.Trim(trimmed, `"'`)); parsed != nil {
		return parsed.String(), true
	}
	return "", false
}

func cyberspaceScopeIPs(scope db.TaskCyberspaceScope) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(value string) {
		parsed := net.ParseIP(strings.TrimSpace(value))
		if parsed == nil {
			return
		}
		canonical := parsed.String()
		if seen[canonical] {
			return
		}
		seen[canonical] = true
		out = append(out, canonical)
	}
	for _, ip := range scope.IPs {
		add(ip)
	}
	for _, cidr := range scope.CIDRs {
		parsed, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			continue
		}
		ones, bits := network.Mask.Size()
		if ones == bits && parsed != nil {
			add(parsed.String())
		}
	}
	return out
}

// defaultCyberspaceQuery derives the engine query from task-owned scope only.
// It never reads stored candidates, so a candidate cannot widen the next search.
func defaultCyberspaceQuery(provider string, scope db.TaskCyberspaceScope) string {
	if provider == "censys" {
		ips := cyberspaceScopeIPs(scope)
		if len(ips) == 0 {
			return ""
		}
		return `ip="` + fofaQueryValue(ips[0]) + `"`
	}
	terms := []string{}
	seenDomains := map[string]bool{}
	switch provider {
	case "fofa", "hunter", "daydaymap":
		for _, root := range scope.Roots {
			root = db.DomainKey(root)
			if root == "" || seenDomains[root] {
				continue
			}
			seenDomains[root] = true
			terms = append(terms, `domain="`+fofaQueryValue(root)+`"`)
		}
		for _, domain := range scope.Domains {
			domain = db.DomainKey(domain)
			if domain == "" || seenDomains[domain] {
				continue
			}
			seenDomains[domain] = true
			if provider == "fofa" {
				terms = append(terms, `host="`+fofaQueryValue(domain)+`"`)
			} else {
				terms = append(terms, `domain="`+fofaQueryValue(domain)+`"`)
			}
		}
		for _, ip := range scope.IPs {
			terms = append(terms, `ip="`+fofaQueryValue(ip)+`"`)
		}
		for _, cidr := range scope.CIDRs {
			terms = append(terms, `ip="`+fofaQueryValue(cidr)+`"`)
		}
		return strings.Join(terms, " || ")
	}
	for _, root := range scope.Roots {
		root = db.DomainKey(root)
		if root == "" || seenDomains[root] {
			continue
		}
		seenDomains[root] = true
		terms = append(terms, "hostname:*."+root)
	}
	for _, domain := range scope.Domains {
		domain = db.DomainKey(domain)
		if domain == "" || seenDomains[domain] {
			continue
		}
		seenDomains[domain] = true
		terms = append(terms, "hostname:"+domain)
	}
	for _, ip := range scope.IPs {
		terms = append(terms, "ip:"+ip)
	}
	for _, cidr := range scope.CIDRs {
		terms = append(terms, "net:"+cidr)
	}
	return strings.Join(terms, " OR ")
}

func fofaQueryValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, `"`, `\"`)
}
