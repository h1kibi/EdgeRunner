package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// 被动空间搜索：FOFA / Shodan 只提供候选与归属证据。
//
// 这里没有任何扫描、资产写入或意图创建路径。候选状态变化只修改候选表自身；
// 资产写入与执行权限仍由既有资产接口和出站门禁决定。

var (
	errCyberspaceNotConfigured = errors.New("cyberspace provider is not configured")
	errCyberspaceTimeout       = errors.New("cyberspace provider timed out")
	errCyberspaceRateLimited   = errors.New("cyberspace provider rate limited")
	errCyberspaceProviderFail  = errors.New("cyberspace provider failed")
	errCyberspaceBadResponse   = errors.New("cyberspace provider returned an invalid response")
)

const (
	cyberspaceMaxQueryBytes = 2048
	cyberspaceMaxBodyBytes  = 64 << 10
	cyberspaceMaxPageSize   = 100
	cyberspaceMaxResults    = 100
	cyberspaceMaxService    = 500
)

type cyberspaceSearchRequest struct {
	Provider string `json:"provider"`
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

type cyberspaceScopeIndex struct {
	roots    map[string]bool
	domains  map[string]bool
	ips      map[string]bool
	networks []*net.IPNet
}

func providerLabel(provider string) string {
	switch provider {
	case "fofa":
		return "FOFA"
	case "shodan":
		return "Shodan"
	}
	return provider
}

func (s *Server) providerSettings(provider string) (config.CyberspaceProviderSettings, bool) {
	switch provider {
	case "fofa":
		return s.cyberspace.FOFA, true
	case "shodan":
		return s.cyberspace.Shodan, true
	default:
		return config.CyberspaceProviderSettings{}, false
	}
}

// ---------- GET /api/tasks/{id}/cyberspace/status ----------

func (s *Server) cyberspaceStatus(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	fofa, _ := s.providerSettings("fofa")
	shodan, _ := s.providerSettings("shodan")
	payload := map[string]any{
		"providers": map[string]any{
			"fofa":   map[string]any{"configured": fofa.Key != "", "base_url": fofa.BaseURL},
			"shodan": map[string]any{"configured": shodan.Key != "", "base_url": shodan.BaseURL},
		},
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
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	if req.Provider != "fofa" && req.Provider != "shodan" {
		writeErr(w, http.StatusBadRequest, "provider 必须是 fofa 或 shodan")
		return
	}
	query, err := normalizeCyberspaceQuery(req.Query)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Page <= 0 {
		req.Page = 1
	}
	if req.PageSize <= 0 {
		req.PageSize = 20
	}
	if req.PageSize > cyberspaceMaxPageSize {
		req.PageSize = cyberspaceMaxPageSize
	}

	settings, _ := s.providerSettings(req.Provider)
	if settings.Key == "" {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s 未配置，请在 config.json 的 cyberspace.%s.key 填写密钥后重试", providerLabel(req.Provider), req.Provider))
		return
	}

	scope, err := pg.TaskCyberspaceScope(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	scopeIndex := buildCyberspaceScopeIndex(scope)
	if query == "" {
		query = defaultCyberspaceQuery(req.Provider, scope)
		if query == "" {
			writeErr(w, http.StatusBadRequest, "任务没有可用于检索的范围，请输入根域或查询")
			return
		}
	}

	timeout := settings.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	started := time.Now()
	drafts, err := searchCyberspaceProvider(ctx, req.Provider, settings, query, req.Page, req.PageSize)
	queryStatus := "success"
	if err != nil {
		switch {
		case errors.Is(err, errCyberspaceTimeout):
			queryStatus = "timeout"
		case errors.Is(err, errCyberspaceRateLimited):
			queryStatus = "rate_limited"
		default:
			queryStatus = "error"
		}
	}
	recordErr := ""
	if err != nil {
		recordErr = err.Error()
	}
	// Usage is forensic bookkeeping; a logging failure must not hide the actual
	// provider error or results.
	_ = pg.RecordTaskCyberspaceQuery(context.Background(), db.TaskCyberspaceQuery{
		TaskID: taskID, Provider: req.Provider, Query: query, Page: req.Page, PageSize: req.PageSize,
		Status: queryStatus, ResultCount: len(drafts), DurationMS: time.Since(started).Milliseconds(), Error: recordErr,
	})
	if err != nil {
		s.writeCyberspaceProviderError(w, req.Provider, err)
		return
	}

	candidates := make([]db.TaskCyberspaceCandidate, 0, len(drafts))
	autoAccepted, pending := 0, 0
	for _, draft := range drafts {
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
		}
		saved, err := pg.UpsertTaskCyberspaceCandidate(input)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		candidates = append(candidates, *saved)
		switch saved.Status {
		case "auto_accepted":
			autoAccepted++
		case "pending":
			pending++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":      req.Provider,
		"query":         query,
		"fetched":       len(drafts),
		"saved":         len(candidates),
		"auto_accepted": autoAccepted,
		"pending":       pending,
		"candidates":    candidates,
		"usage":         cyberspaceUsage(pg, taskID),
	})
}

func cyberspaceUsage(pg *db.DB, taskID int64) db.TaskCyberspaceUsage {
	usage, _ := pg.TaskCyberspaceUsage(taskID)
	return usage
}

func (s *Server) writeCyberspaceProviderError(w http.ResponseWriter, provider string, err error) {
	label := providerLabel(provider)
	switch {
	case errors.Is(err, errCyberspaceNotConfigured):
		writeErr(w, http.StatusBadRequest, label+" 未配置")
	case errors.Is(err, errCyberspaceTimeout):
		writeErr(w, http.StatusGatewayTimeout, label+" 请求超时；本次候选拉取失败，任务继续运行")
	case errors.Is(err, errCyberspaceRateLimited):
		writeErr(w, http.StatusTooManyRequests, label+" 返回限流；本次候选拉取失败，任务继续运行")
	case errors.Is(err, errCyberspaceBadResponse):
		writeErr(w, http.StatusBadGateway, label+" 返回格式错误；本次候选拉取失败，任务继续运行")
	default:
		writeErr(w, http.StatusBadGateway, label+" 请求失败；本次候选拉取失败，任务继续运行")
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

// ---------- provider requests ----------

func searchCyberspaceProvider(ctx context.Context, provider string, settings config.CyberspaceProviderSettings, query string, page, pageSize int) ([]cyberspaceDraft, error) {
	client := &http.Client{Timeout: settings.Timeout}
	if client.Timeout <= 0 {
		client.Timeout = 20 * time.Second
	}
	switch provider {
	case "fofa":
		return searchFOFA(ctx, client, settings, query, page, pageSize)
	case "shodan":
		return searchShodan(ctx, client, settings, query, page, pageSize)
	default:
		return nil, errCyberspaceProviderFail
	}
}

func cyberspaceTransportError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errCyberspaceTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errCyberspaceTimeout
	}
	return fmt.Errorf("%w: %v", errCyberspaceProviderFail, err)
}

func cyberspaceStatusError(status int) error {
	switch status {
	case http.StatusTooManyRequests:
		return errCyberspaceRateLimited
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusPaymentRequired:
		return fmt.Errorf("%w: HTTP %d", errCyberspaceProviderFail, status)
	default:
		return fmt.Errorf("%w: HTTP %d", errCyberspaceProviderFail, status)
	}
}

func readCyberspaceBody(body io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, 4<<20))
	if err != nil {
		return nil, cyberspaceTransportError(err)
	}
	return raw, nil
}

var fofaFields = []string{
	"host", "ip", "port", "protocol", "title", "server", "domain",
	"cert", "asn", "org", "icp", "updated_at", "cname",
}

func searchFOFA(ctx context.Context, client *http.Client, settings config.CyberspaceProviderSettings, query string, page, pageSize int) ([]cyberspaceDraft, error) {
	if strings.TrimSpace(settings.Key) == "" {
		return nil, errCyberspaceNotConfigured
	}
	base := strings.TrimRight(settings.BaseURL, "/")
	if base == "" {
		base = "https://fofa.info"
	}
	values := url.Values{}
	values.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
	values.Set("fields", strings.Join(fofaFields, ","))
	values.Set("size", strconv.Itoa(pageSize))
	values.Set("page", strconv.Itoa(page))
	values.Set("key", settings.Key)
	if settings.Email != "" {
		values.Set("email", settings.Email)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/search/all?"+values.Encode(), nil)
	if err != nil {
		return nil, errCyberspaceProviderFail
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, cyberspaceTransportError(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, cyberspaceStatusError(res.StatusCode)
	}
	body, err := readCyberspaceBody(res.Body)
	if err != nil {
		return nil, err
	}
	var data struct {
		Error   bool       `json:"error"`
		Results [][]string `json:"results"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("%w: invalid FOFA response", errCyberspaceBadResponse)
	}
	if data.Error {
		return nil, fmt.Errorf("%w: FOFA returned an error", errCyberspaceProviderFail)
	}
	if len(data.Results) > cyberspaceMaxResults {
		data.Results = data.Results[:cyberspaceMaxResults]
	}
	out := make([]cyberspaceDraft, 0, len(data.Results))
	for _, row := range data.Results {
		if draft, ok := fofaRowDraft(row); ok {
			out = append(out, draft)
		}
	}
	return out, nil
}

func fofaRowDraft(row []string) (cyberspaceDraft, bool) {
	field := func(index int) string {
		if index < 0 || index >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[index])
	}
	rawHost := field(0)
	ip := field(1)
	port := parseCyberspacePort(field(2))
	protocol := field(3)
	title := field(4)
	server := field(5)
	domainField := field(6)
	cert := field(7)
	asn := field(8)
	org := field(9)
	icp := field(10)
	updated := field(11)
	cname := field(12)

	hostname := cyberspaceHostname(rawHost)
	if hostname == "" {
		hostname = db.DomainKey(domainField)
	}
	if net.ParseIP(hostname) != nil {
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
	cnames := splitCyberspaceCNAMEs(cname)
	cdnSignals := cyberspaceCDNSignals(org, asn, server, cert)
	ownership := map[string]any{
		"provider":    "FOFA",
		"certificate": cert,
		"asn":         asn,
		"org":         org,
		"icp":         icp,
		"server":      server,
		"protocol":    protocol,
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
	return cyberspaceDraft{
		Source:            "fofa",
		Target:            target,
		Kind:              cyberspaceKind(hostname, port, false),
		Hostname:          hostname,
		RootDomain:        root,
		IP:                ip,
		Port:              port,
		Service:           cyberspaceServiceSummary(title, protocol, server),
		OwnershipEvidence: pruneCyberspaceOwnership(ownership),
		DNSEvidence:       dns,
		ProviderUpdatedAt: parseCyberspaceTime(updated),
		CDN:               len(cdnSignals) > 0,
		CNAMEs:            cnames,
	}, true
}

type shodanMatch struct {
	IPStr     string   `json:"ip_str"`
	Port      int      `json:"port"`
	Hostnames []string `json:"hostnames"`
	Domains   []string `json:"domains"`
	Org       string   `json:"org"`
	ISP       string   `json:"isp"`
	ASN       string   `json:"asn"`
	Product   string   `json:"product"`
	Version   string   `json:"version"`
	Transport string   `json:"transport"`
	Timestamp string   `json:"timestamp"`
	Title     string   `json:"title"`
	HTTP      struct {
		Title  string `json:"title"`
		Server string `json:"server"`
	} `json:"http"`
	SSL struct {
		Cert struct {
			Subject struct {
				CN string `json:"CN"`
			} `json:"subject"`
			Issuer struct {
				O string `json:"O"`
			} `json:"issuer"`
		} `json:"cert"`
	} `json:"ssl"`
	Location struct {
		CountryName string `json:"country_name"`
	} `json:"location"`
}

func searchShodan(ctx context.Context, client *http.Client, settings config.CyberspaceProviderSettings, query string, page, pageSize int) ([]cyberspaceDraft, error) {
	if strings.TrimSpace(settings.Key) == "" {
		return nil, errCyberspaceNotConfigured
	}
	base := strings.TrimRight(settings.BaseURL, "/")
	if base == "" {
		base = "https://api.shodan.io"
	}
	values := url.Values{}
	values.Set("key", settings.Key)
	values.Set("query", query)
	values.Set("page", strconv.Itoa(page))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/shodan/host/search?"+values.Encode(), nil)
	if err != nil {
		return nil, errCyberspaceProviderFail
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, cyberspaceTransportError(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, cyberspaceStatusError(res.StatusCode)
	}
	body, err := readCyberspaceBody(res.Body)
	if err != nil {
		return nil, err
	}
	var data struct {
		Matches []shodanMatch `json:"matches"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("%w: invalid Shodan response", errCyberspaceBadResponse)
	}
	if len(data.Matches) > cyberspaceMaxResults {
		data.Matches = data.Matches[:cyberspaceMaxResults]
	}
	out := make([]cyberspaceDraft, 0, len(data.Matches))
	for _, match := range data.Matches {
		if draft, ok := shodanMatchDraft(match); ok {
			out = append(out, draft)
		}
	}
	return out, nil
}

func shodanMatchDraft(match shodanMatch) (cyberspaceDraft, bool) {
	ip := strings.TrimSpace(match.IPStr)
	hostname := ""
	for _, host := range match.Hostnames {
		if host = db.DomainKey(host); host != "" && net.ParseIP(host) == nil {
			hostname = host
			break
		}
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
	port := match.Port
	var portPtr *int
	if port > 0 {
		portPtr = &port
	}
	certCN := strings.TrimSpace(match.SSL.Cert.Subject.CN)
	certIssuer := strings.TrimSpace(match.SSL.Cert.Issuer.O)
	service := cyberspaceServiceSummary(match.HTTP.Title, match.Title, match.Product, match.Version, match.HTTP.Server)
	cdnSignals := cyberspaceCDNSignals(match.Org, match.ISP, match.ASN, certIssuer, match.Product, match.HTTP.Server)
	ownership := map[string]any{
		"provider":            "Shodan",
		"certificate_subject": certCN,
		"certificate_issuer":  certIssuer,
		"asn":                 match.ASN,
		"org":                 match.Org,
		"isp":                 match.ISP,
		"product":             match.Product,
		"version":             match.Version,
		"transport":           match.Transport,
		"domains":             match.Domains,
		"hostnames":           match.Hostnames,
		"country":             match.Location.CountryName,
	}
	dns := map[string]any{
		"domain":      hostname,
		"cdn":         len(cdnSignals) > 0,
		"cdn_signals": cdnSignals,
		"addresses":   []string{},
	}
	if ip != "" {
		dns["addresses"] = []string{ip}
	}
	if len(match.Domains) > 0 {
		dns["domains"] = match.Domains
	}
	return cyberspaceDraft{
		Source:            "shodan",
		Target:            target,
		Kind:              cyberspaceKind(hostname, portPtr, false),
		Hostname:          hostname,
		RootDomain:        root,
		IP:                ip,
		Port:              portPtr,
		Service:           service,
		OwnershipEvidence: pruneCyberspaceOwnership(ownership),
		DNSEvidence:       dns,
		ProviderUpdatedAt: parseCyberspaceTime(match.Timestamp),
		CDN:               len(cdnSignals) > 0,
	}, true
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

// defaultCyberspaceQuery derives the provider query from task-owned scope only.
// It never reads stored candidates, so a candidate cannot widen the next search.
func defaultCyberspaceQuery(provider string, scope db.TaskCyberspaceScope) string {
	terms := []string{}
	seenDomains := map[string]bool{}
	if provider == "fofa" {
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
			terms = append(terms, `host="`+fofaQueryValue(domain)+`"`)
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
