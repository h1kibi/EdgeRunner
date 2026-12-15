package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	cyberMapAgentKey           = "cybermap"
	cyberMapJSONMaxBytes       = 16 << 20
	cyberMapRefreshTimeout     = 5 * time.Second
	cyberMapDefaultQuerySize   = 20
	cyberMapMaxQuerySize       = 100
	cyberMapDefaultExportSize  = 100
	cyberMapMaxExportSize      = 1000
	cyberMapMaxQueryBytes      = 4096
	cyberMapMaxFields          = 64
	cyberMapMaxExportRecords   = 100000
	cyberMapMaxExportPages     = 100
	cyberMapAgentRunMinTimeout = 3 * time.Minute
)

// cyberMapRawSearchRequest mirrors CyberMap's SearchRequest for standalone
// queries and exports. It is deliberately separate from the task-scoped
// candidate-search payload: standalone calls do not carry task scope.
type cyberMapRawSearchRequest struct {
	Query      string   `json:"query"`
	Fields     []string `json:"fields,omitempty"`
	Size       int      `json:"size,omitempty"`
	Full       bool     `json:"full,omitempty"`
	Cursor     string   `json:"cursor,omitempty"`
	Continuous bool     `json:"continuous,omitempty"`
	Page       int      `json:"page,omitempty"`
	MaxRecords int      `json:"max_records,omitempty"`
	MaxPages   int      `json:"max_pages,omitempty"`
	CostBudget *int     `json:"cost_budget,omitempty"`
	DedupeBy   []string `json:"dedupe_by,omitempty"`
}

type cyberMapJobInfo struct {
	JobID       string
	Kind        string
	Status      string
	Filename    string
	RecordCount int64
	Error       string
}

func (s *Server) cyberMapService() (baseURL, token string, timeout time.Duration, err error) {
	if s == nil {
		return "", "", 0, fmt.Errorf("%w%s", errCyberspaceNotConfigured, cyberMapNotConfiguredHint)
	}
	cfg := s.cyberMapSettingsSnapshot()
	baseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	token = strings.TrimSpace(cfg.Token)
	if baseURL == "" || token == "" {
		return "", "", 0, fmt.Errorf("%w%s", errCyberspaceNotConfigured, cyberMapNotConfiguredHint)
	}
	timeout = cfg.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return baseURL, token, timeout, nil
}

// cyberMapJSON issues a bounded JSON request and redacts the service token from
// any echoed response before returning it to callers/tools.
func (s *Server) cyberMapJSON(ctx context.Context, method, path string, body any, timeout time.Duration) (json.RawMessage, error) {
	baseURL, token, defaultTimeout, err := s.cyberMapService()
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("%w: 请求编码失败: %v", errCyberspaceProviderFail, err)
		}
		reader = bytes.NewReader(encoded)
	}
	target := baseURL + path
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCyberspaceNetwork, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "EdgeRunner-CyberMap")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: timeout}
	res, err := client.Do(req)
	if err != nil {
		return nil, cyberspaceTransportError(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, cyberMapJSONMaxBytes+1))
	if err != nil {
		return nil, cyberspaceTransportError(err)
	}
	if len(raw) > cyberMapJSONMaxBytes {
		return nil, fmt.Errorf("%w: 响应正文过大", errCyberspaceBadResponse)
	}
	if res.StatusCode != http.StatusOK {
		return nil, cyberMapStatusError(res.StatusCode, raw, token)
	}
	raw = bytes.ReplaceAll(raw, []byte(token), []byte("[redacted]"))
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: 空响应", errCyberspaceBadResponse)
	}
	if !json.Valid(trimmed) {
		return nil, fmt.Errorf("%w: 返回非 JSON 响应", errCyberspaceBadResponse)
	}
	return json.RawMessage(trimmed), nil
}

func normalizeCyberMapQuery(raw string) (string, error) {
	query := strings.TrimSpace(raw)
	if query == "" {
		return "", fmt.Errorf("查询条件不能为空")
	}
	if len(query) > cyberMapMaxQueryBytes {
		return "", fmt.Errorf("查询条件不能超过 %d 字节", cyberMapMaxQueryBytes)
	}
	for _, r := range query {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("查询条件不能包含控制字符")
		}
	}
	return query, nil
}

func normalizeCyberMapFields(engine string, fields []string) ([]string, error) {
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" || seen[field] {
			continue
		}
		seen[field] = true
		out = append(out, field)
	}
	if len(out) == 0 {
		out = append(out, cyberspaceEngineFields[engine]...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s 缺少默认字段", providerLabel(engine))
	}
	if len(out) > cyberMapMaxFields {
		return nil, fmt.Errorf("fields 最多 %d 个", cyberMapMaxFields)
	}
	return out, nil
}

func validCyberMapEngine(engine string) bool {
	return validCyberspaceProvider(engine)
}

func normalizeCyberMapEngine(raw string) (string, error) {
	engine := strings.ToLower(strings.TrimSpace(raw))
	if engine == "" {
		return "", fmt.Errorf("engine 不能为空，可选 fofa、shodan、hunter、daydaymap、censys")
	}
	if !validCyberMapEngine(engine) {
		return "", fmt.Errorf("engine 必须是 fofa、shodan、hunter、daydaymap 或 censys")
	}
	return engine, nil
}

func (s *Server) cyberMapSearchRaw(ctx context.Context, engine string, req cyberMapRawSearchRequest) (cyberMapSearchPage, error) {
	var page cyberMapSearchPage
	engine, err := normalizeCyberMapEngine(engine)
	if err != nil {
		return page, err
	}
	path, ok := cyberspaceEnginePaths[engine]
	if !ok {
		return page, fmt.Errorf("未知引擎 %s", engine)
	}
	query, err := normalizeCyberMapQuery(req.Query)
	if err != nil {
		return page, err
	}
	req.Query = query
	usingDefaultFields := len(req.Fields) == 0
	fields, err := normalizeCyberMapFields(engine, req.Fields)
	if err != nil {
		return page, err
	}
	req.Fields = fields
	if req.Size <= 0 {
		req.Size = cyberMapDefaultQuerySize
	}
	if req.Size > cyberMapMaxQuerySize {
		req.Size = cyberMapMaxQuerySize
	}
	if req.Page <= 0 {
		req.Page = 1
	}
	if req.Page > cyberspaceMaxPage {
		return page, fmt.Errorf("page 不能超过 %d", cyberspaceMaxPage)
	}
	if req.Cursor != "" {
		if engine != "fofa" {
			return page, fmt.Errorf("只有 FOFA 支持 cursor 翻页，其他引擎请使用 page")
		}
		path = "/v1/search/next"
		req.Continuous = true
	}
	if engine == "censys" {
		if _, ok := parseCensysEntityIP(query); !ok {
			return page, fmt.Errorf(`Censys 仅支持按 IP 的实体查询，请输入 IP（例如 ip="1.2.3.4"）`)
		}
	}
	raw, err := s.cyberMapJSON(ctx, http.MethodPost, path, req, 0)
	if err != nil {
		if fallback := cyberspaceEngineFieldFallback[engine]; len(fallback) > 0 && usingDefaultFields && cyberMapFieldPermissionError(err) {
			req.Fields = fallback
			raw, err = s.cyberMapJSON(ctx, http.MethodPost, path, req, 0)
		}
		if err != nil {
			return page, err
		}
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return page, fmt.Errorf("%w: %v", errCyberspaceBadResponse, err)
	}
	if len(page.Records) > req.Size {
		page.Records = page.Records[:req.Size]
	}
	return page, nil
}

func validCyberMapHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", fmt.Errorf("host 不能为空")
	}
	if utf8.RuneCountInString(host) > 512 {
		return "", fmt.Errorf("host 过长")
	}
	for _, r := range host {
		if unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune(`/?#\`, r) {
			return "", fmt.Errorf("host 包含非法字符")
		}
	}
	return host, nil
}

func (s *Server) cyberMapHostProfileRaw(ctx context.Context, engine, host string, detail bool) (json.RawMessage, error) {
	engine, err := normalizeCyberMapEngine(engine)
	if err != nil {
		return nil, err
	}
	host, err = validCyberMapHost(host)
	if err != nil {
		return nil, err
	}
	var path string
	switch engine {
	case "fofa":
		path = "/v1/hosts/" + url.PathEscape(host)
	case "shodan":
		path = "/v1/shodan/hosts/" + url.PathEscape(host)
	case "hunter":
		path = "/v1/hunter/hosts/" + url.PathEscape(host)
	case "daydaymap":
		path = "/v1/daydaymap/hosts/" + url.PathEscape(host)
	case "censys":
		path = "/v1/censys/hosts/" + url.PathEscape(host)
	default:
		return nil, fmt.Errorf("未知引擎 %s", engine)
	}
	q := url.Values{}
	q.Set("detail", strconv.FormatBool(detail))
	return s.cyberMapJSON(ctx, http.MethodGet, path+"?"+q.Encode(), nil, 0)
}

func (s *Server) cyberMapStatsRaw(ctx context.Context, engine, query string, fields []string, size int) (json.RawMessage, error) {
	engine, err := normalizeCyberMapEngine(engine)
	if err != nil {
		return nil, err
	}
	if engine != "fofa" && engine != "shodan" {
		return nil, fmt.Errorf("%s 不支持统计接口；仅 FOFA、Shodan 支持统计", providerLabel(engine))
	}
	query, err = normalizeCyberMapQuery(query)
	if err != nil {
		return nil, err
	}
	fields, err = normalizeCyberMapFields(engine, fields)
	if err != nil {
		return nil, err
	}
	if len(fields) > 16 {
		return nil, fmt.Errorf("统计维度最多 16 个")
	}
	if size <= 0 {
		size = 5
	}
	if size > 50 {
		size = 50
	}
	path := "/v1/stats"
	if engine == "shodan" {
		path = "/v1/shodan/stats"
	}
	return s.cyberMapJSON(ctx, http.MethodPost, path, map[string]any{
		"query": query, "fields": fields, "size": size,
	}, 0)
}

func cyberMapAccountPath(engine string) (string, bool) {
	switch engine {
	case "fofa":
		return "/v1/account", true
	case "shodan":
		return "/v1/shodan/account", true
	case "hunter":
		return "/v1/hunter/account", true
	case "daydaymap":
		return "/v1/daydaymap/account", true
	case "censys":
		return "/v1/censys/account", true
	default:
		return "", false
	}
}

func (s *Server) cyberMapAccountRaw(ctx context.Context, engine string) (json.RawMessage, error) {
	engine, err := normalizeCyberMapEngine(engine)
	if err != nil {
		return nil, err
	}
	path, ok := cyberMapAccountPath(engine)
	if !ok {
		return nil, fmt.Errorf("未知引擎 %s", engine)
	}
	return s.cyberMapJSON(ctx, http.MethodGet, path, nil, 0)
}

func (s *Server) cyberMapAccountsRaw(ctx context.Context) (map[string]json.RawMessage, map[string]string) {
	type result struct {
		engine string
		raw    json.RawMessage
		err    error
	}
	ch := make(chan result, len(cyberspaceEngineOrder))
	for _, engine := range cyberspaceEngineOrder {
		go func(engine string) {
			raw, err := s.cyberMapAccountRaw(ctx, engine)
			ch <- result{engine: engine, raw: raw, err: err}
		}(engine)
	}
	accounts := map[string]json.RawMessage{}
	errorsMap := map[string]string{}
	token := s.cyberMapToken()
	for range cyberspaceEngineOrder {
		r := <-ch
		if r.err != nil {
			errorsMap[r.engine] = cyberMapSanitize(r.err.Error(), token)
			continue
		}
		accounts[r.engine] = r.raw
	}
	return accounts, errorsMap
}

func (s *Server) cyberMapCatalogRaw(ctx context.Context, kind, keyword string) (json.RawMessage, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		kind = "fields"
	}
	var path string
	switch kind {
	case "fields":
		path = "/v1/fields"
	case "syntax":
		path = "/v1/syntax"
	case "rules":
		path = "/v1/rules"
		if keyword = strings.TrimSpace(keyword); keyword != "" {
			path += "?" + url.Values{"keyword": []string{keyword}}.Encode()
		}
	default:
		return nil, fmt.Errorf("kind 必须是 fields、syntax 或 rules")
	}
	return s.cyberMapJSON(ctx, http.MethodGet, path, nil, 0)
}

func validCyberMapJobID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > 128 {
		return "", fmt.Errorf("job_id 无效")
	}
	for _, r := range id {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			continue
		}
		return "", fmt.Errorf("job_id 包含非法字符")
	}
	return id, nil
}

func cyberMapStringField(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := values[key]; ok {
			if text := cyberMapAnyString(value); text != "" {
				return text
			}
		}
	}
	return ""
}

func cyberMapNumberField(value any) int64 {
	switch typed := value.(type) {
	case float64:
		if typed >= 0 {
			return int64(typed)
		}
	case json.Number:
		if n, err := typed.Int64(); err == nil && n >= 0 {
			return n
		}
	case int:
		if typed >= 0 {
			return int64(typed)
		}
	case int64:
		if typed >= 0 {
			return typed
		}
	}
	return 0
}

func cyberMapJobErrorText(obj map[string]any, token string) string {
	raw, ok := obj["error"]
	if !ok || raw == nil {
		return ""
	}
	var text string
	switch typed := raw.(type) {
	case string:
		text = typed
	case map[string]any:
		code := cyberMapAnyString(typed["code"])
		message := cyberMapAnyString(typed["message"])
		if code != "" && message != "" && code != message {
			text = code + ": " + message
		} else if message != "" {
			text = message
		} else {
			text = code
		}
	default:
		if encoded, err := json.Marshal(typed); err == nil {
			text = string(encoded)
		}
	}
	return cyberMapSanitize(text, token)
}

func parseCyberMapJob(raw json.RawMessage, token string) (cyberMapJobInfo, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return cyberMapJobInfo{}, fmt.Errorf("%w: %v", errCyberspaceBadResponse, err)
	}
	info := cyberMapJobInfo{
		JobID:  cyberMapStringField(obj, "id", "job_id"),
		Kind:   cyberMapStringField(obj, "kind"),
		Status: strings.ToLower(strings.TrimSpace(cyberMapStringField(obj, "status"))),
		Error:  cyberMapJobErrorText(obj, token),
	}
	if payload, ok := obj["payload"].(map[string]any); ok {
		info.Filename = cyberMapStringField(payload, "filename")
	}
	if artifact, ok := obj["artifact_path"].(string); ok && info.Filename == "" {
		info.Filename = filepath.Base(artifact)
	}
	if result, ok := obj["result"].(map[string]any); ok {
		info.RecordCount = cyberMapNumberField(result["records"])
	}
	if info.JobID == "" {
		return cyberMapJobInfo{}, fmt.Errorf("%w: 任务响应缺少 id", errCyberspaceBadResponse)
	}
	return info, nil
}

func sanitizeCyberMapExportFilename(raw, engine, format string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		name = fmt.Sprintf("cybermap-%s-%s.%s", engine, time.Now().UTC().Format("20060102-150405"), format)
	}
	if utf8.RuneCountInString(name) > 128 {
		return "", fmt.Errorf("filename 最多 128 个字符")
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return "", fmt.Errorf("filename 不能包含控制字符或路径分隔符")
		}
	}
	if filepath.Ext(name) == "" {
		name += "." + format
	}
	return name, nil
}

func (s *Server) cyberMapCreateExport(ctx context.Context, engine, format, filename string, req cyberMapRawSearchRequest) (cyberMapJobInfo, error) {
	engine, err := normalizeCyberMapEngine(engine)
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "csv"
	}
	if format != "jsonl" && format != "csv" && format != "xlsx" {
		return cyberMapJobInfo{}, fmt.Errorf("format 必须是 jsonl、csv 或 xlsx")
	}
	query, err := normalizeCyberMapQuery(req.Query)
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	fields, err := normalizeCyberMapFields(engine, req.Fields)
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	if engine == "censys" {
		if _, ok := parseCensysEntityIP(query); !ok {
			return cyberMapJobInfo{}, fmt.Errorf(`Censys 仅支持按 IP 的实体查询，请输入 IP（例如 ip="1.2.3.4"）`)
		}
	}
	if req.Size <= 0 {
		req.Size = cyberMapDefaultExportSize
	}
	if req.Size > cyberMapMaxExportSize {
		req.Size = cyberMapMaxExportSize
	}
	if req.MaxRecords <= 0 {
		req.MaxRecords = 1000
	}
	if req.MaxRecords > cyberMapMaxExportRecords {
		return cyberMapJobInfo{}, fmt.Errorf("max_records 不能超过 %d", cyberMapMaxExportRecords)
	}
	if req.MaxPages <= 0 {
		req.MaxPages = 10
	}
	if req.MaxPages > cyberMapMaxExportPages {
		return cyberMapJobInfo{}, fmt.Errorf("max_pages 不能超过 %d", cyberMapMaxExportPages)
	}
	filename, err = sanitizeCyberMapExportFilename(filename, engine, format)
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	search := cyberMapRawSearchRequest{
		Query:      query,
		Fields:     fields,
		Size:       req.Size,
		Full:       req.Full,
		Page:       1,
		MaxRecords: req.MaxRecords,
		MaxPages:   req.MaxPages,
		CostBudget: req.CostBudget,
		DedupeBy:   req.DedupeBy,
	}
	body := map[string]any{
		"search":   search,
		"format":   format,
		"filename": filename,
		"engine":   engine,
	}
	raw, err := s.cyberMapJSON(ctx, http.MethodPost, "/v1/exports", body, 0)
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	info, err := parseCyberMapJob(raw, s.cyberMapToken())
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	if info.Filename == "" {
		info.Filename = filename
	}
	if s.m != nil && s.m.pg != nil {
		if _, err := s.m.pg.CreateCyberMapExport(info.JobID, engine, format, query, info.Filename, info.Status); err != nil {
			return cyberMapJobInfo{}, fmt.Errorf("保存导出任务失败: %w", err)
		}
	}
	return info, nil
}

func (s *Server) cyberMapGetJob(ctx context.Context, jobID string) (cyberMapJobInfo, error) {
	id, err := validCyberMapJobID(jobID)
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	raw, err := s.cyberMapJSON(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(id), nil, 0)
	if err != nil {
		return cyberMapJobInfo{}, err
	}
	return parseCyberMapJob(raw, s.cyberMapToken())
}

func (s *Server) cyberMapAgentRunRaw(ctx context.Context, payload map[string]any) (json.RawMessage, error) {
	timeout := s.cyberMapTimeout()
	if timeout < cyberMapAgentRunMinTimeout {
		timeout = cyberMapAgentRunMinTimeout
	}
	return s.cyberMapJSON(ctx, http.MethodPost, "/v1/agent/runs", payload, timeout)
}

func (s *Server) cyberMapRefreshExport(ctx context.Context, e *db.CyberMapExport) error {
	if e == nil || !s.cyberMapConfigured() || s.m == nil || s.m.pg == nil {
		return nil
	}
	if e.Status == "completed" || e.Status == "failed" {
		return nil
	}
	info, err := s.cyberMapGetJob(ctx, e.JobID)
	if err != nil {
		return err
	}
	status := info.Status
	if status == "" {
		status = e.Status
	}
	recordCount := info.RecordCount
	if recordCount < e.RecordCount {
		recordCount = e.RecordCount
	}
	filename := e.Filename
	if strings.TrimSpace(info.Filename) != "" {
		if name, err := sanitizeCyberMapExportFilename(info.Filename, e.Engine, e.Format); err == nil {
			filename = name
		}
	}
	errText := cyberMapSanitize(info.Error, s.cyberMapToken())
	if status == "failed" && errText == "" {
		errText = "CyberMap 导出任务失败（未提供服务端错误信息）"
	}
	if err := s.m.pg.UpdateCyberMapExport(e.JobID, status, filename, recordCount, errText); err != nil {
		return err
	}
	e.Status = status
	e.RecordCount = recordCount
	e.Error = errText
	e.Filename = filename
	e.UpdatedAt = time.Now()
	return nil
}

func (s *Server) cyberMapOpenArtifact(ctx context.Context, jobID string) (*http.Response, error) {
	baseURL, token, _, err := s.cyberMapService()
	if err != nil {
		return nil, err
	}
	id, err := validCyberMapJobID(jobID)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/artifacts/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCyberspaceNetwork, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "EdgeRunner-CyberMap")
	client := &http.Client{}
	res, err := client.Do(req)
	if err != nil {
		return nil, cyberspaceTransportError(err)
	}
	if res.StatusCode != http.StatusOK {
		defer res.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		return nil, cyberMapStatusError(res.StatusCode, raw, token)
	}
	return res, nil
}

func (s *Server) cyberMapStatusPayload() map[string]any {
	cfg := s.cyberMapSettingsSnapshot()
	configured := strings.TrimSpace(cfg.BaseURL) != "" && strings.TrimSpace(cfg.Token) != ""
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	engines := make([]map[string]any, 0, len(cyberspaceEngineOrder))
	for _, engine := range cyberspaceEngineOrder {
		engines = append(engines, map[string]any{
			"engine":     engine,
			"label":      providerLabel(engine),
			"configured": configured,
		})
	}
	return map[string]any{
		"configured":      configured,
		"base_url":        strings.TrimSpace(cfg.BaseURL),
		"token_set":       strings.TrimSpace(cfg.Token) != "",
		"timeout_seconds": int(timeout / time.Second),
		"source":          s.cyberMapConfigSource(),
		"engines":         engines,
	}
}

// GET /api/cybermap/status
func (s *Server) cyberMapStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.cyberMapStatusPayload())
}

// GET /api/cybermap/exports
func (s *Server) cyberMapListExports(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, err := pg.ListCyberMapExports(50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.cyberMapConfigured() {
		var wg sync.WaitGroup
		for _, row := range rows {
			if row.Status == "completed" || row.Status == "failed" {
				continue
			}
			wg.Add(1)
			go func(item *db.CyberMapExport) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(r.Context(), cyberMapRefreshTimeout)
				defer cancel()
				s.cyberMapRefreshExport(ctx, item)
			}(row)
		}
		wg.Wait()
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}

// cyberMapDownloadFilename keeps only a single safe filename component; invalid
// upstream names fall back to the job id so Content-Disposition cannot carry
// path separators or control characters.
func cyberMapDownloadFilename(raw, jobID, format string) string {
	name := strings.TrimSpace(raw)
	valid := name != "" && utf8.RuneCountInString(name) <= 128
	if valid {
		for _, r := range name {
			if unicode.IsControl(r) || r == '/' || r == '\\' {
				valid = false
				break
			}
		}
	}
	if !valid {
		ext := strings.TrimSpace(format)
		if ext == "" {
			ext = "bin"
		}
		name = jobID + "." + ext
	}
	if format != "" && filepath.Ext(name) == "" {
		name += "." + format
	}
	return name
}

// GET /api/cybermap/exports/{job_id}/artifact
func (s *Server) cyberMapDownloadExport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	jobID, err := validCyberMapJobID(r.PathValue("job_id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	row, err := pg.GetCyberMapExport(jobID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if row == nil {
		writeErr(w, http.StatusNotFound, "导出任务不存在")
		return
	}
	refreshErr := s.cyberMapRefreshExport(r.Context(), row)
	if row.Status == "failed" {
		message := "导出任务失败"
		if strings.TrimSpace(row.Error) != "" {
			message += "：" + row.Error
		}
		writeErr(w, http.StatusConflict, message)
		return
	}
	if row.Status != "completed" {
		if refreshErr != nil {
			writeErr(w, http.StatusBadGateway, "刷新导出任务状态失败："+cyberMapSanitize(refreshErr.Error(), s.cyberMapToken()))
			return
		}
		writeErr(w, http.StatusConflict, "导出任务尚未完成")
		return
	}
	res, err := s.cyberMapOpenArtifact(r.Context(), jobID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, cyberMapSanitize(err.Error(), s.cyberMapToken()))
		return
	}
	defer res.Body.Close()
	// Upstream artifacts are untrusted: always force a safe download response
	// shape and never forward upstream Content-Type/Content-Disposition.
	filename := cyberMapDownloadFilename(row.Filename, jobID, row.Format)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filename}); disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	} else {
		w.Header().Set("Content-Disposition", "attachment")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, res.Body)
}
