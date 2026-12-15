package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"mime/multipart"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	applicationModelFromTrafficToolName = "application_model_from_traffic"
	applicationModelTrafficDefaultLimit = 100
	applicationModelTrafficMaxLimit     = 500
	applicationModelTrafficMaxEndpoints = 100
	applicationModelTrafficMaxObjects   = 50
	applicationModelTrafficMaxParams    = 30
	applicationModelTrafficMaxPathLen   = 300
	applicationModelTrafficMaxHeadBytes = 16 * 1024
	applicationModelTrafficMaxBodyBytes = 128 * 1024
)

var uuidTrafficSegment = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// trafficApplicationModelDraft is the deterministic candidate extracted from a
// task's recorded traffic. Roles, tenants, states and invariants are deliberately
// left empty: none of them can be proven from request shape alone.
type trafficApplicationModelDraft struct {
	Name       string
	Source     string
	Endpoints  []db.ApplicationEndpoint
	Objects    []db.ApplicationObject
	Provenance map[string]string
	Scanned    int
	Parsed     int
	Skipped    int
	Truncated  bool
}

type trafficParsedRequest struct {
	Method        string
	Target        string
	ContentType   string
	Body          []byte
	BodyTruncated bool
}

func (s *Server) applicationModelTrafficTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolApplicationModelFromTraffic()}
}

// toolApplicationModelFromTraffic reads only this task's recorded exchanges,
// derives candidate endpoints/objects/parameter names, and optionally merges
// them into an application model. It never sends a request or creates findings.
func (s *Server) toolApplicationModelFromTraffic() actool.CoreTool {
	return wrTool(applicationModelFromTrafficToolName,
		"从本任务已录制的 HTTP 流量确定性抽取应用模型候选（方法+规范化路径、对象候选、查询/表单/JSON 参数名）。"+
			"只读本地流量，不重新发包，不写资产/意图/发现，不自动执行差分请求。默认仅返回草稿；save=true 时合并写入本任务同名 application_models，"+
			"保留已有角色/租户/状态/不变量与人工 provenance。角色、租户、业务状态仍需人工或应用模型确认。",
		objSchema(map[string]any{
			"model_name": map[string]any{
				"type":        "string",
				"description": "模型名称；留空默认 traffic，save=true 时写入或合并该名称的任务模型",
				"default":     "traffic",
			},
			"host": strParam("可选：按主机过滤，支持裸主机、主机:端口或完整 URL；留空处理本任务最近流量"),
			"limit": map[string]any{
				"type":        "integer",
				"description": "扫描的最近流量条数，默认 100，最大 500",
				"default":     applicationModelTrafficDefaultLimit,
			},
			"save": map[string]any{
				"type":        "boolean",
				"description": "是否写入本任务 application_models，默认 false（仅返回草稿）",
				"default":     false,
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("数据库不可用，无法提取应用模型"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 {
				return actool.Errorf("缺少当前任务上下文，无法从流量提取应用模型"), nil
			}
			var a struct {
				ModelName string `json:"model_name"`
				Host      string `json:"host"`
				Limit     int    `json:"limit"`
				Save      bool   `json:"save"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(applicationModelFromTrafficToolName + " 参数不是合法 JSON：" + err.Error()), nil
			}
			name := strings.TrimSpace(a.ModelName)
			if name == "" {
				name = "traffic"
			}
			if utf8.RuneCountInString(name) > 64 || strings.ContainsAny(name, "\r\n\t") {
				return actool.Errorf("model_name 最多 64 个字符且不能包含控制字符"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = applicationModelTrafficDefaultLimit
			}
			if limit > applicationModelTrafficMaxLimit {
				limit = applicationModelTrafficMaxLimit
			}
			tr := s.m.Traffic()
			if tr == nil {
				return actool.Errorf("当前未启用流量录制，无法读取本任务流量"), nil
			}
			rows, err := tr.TaskExchanges(ri.TaskID, a.Host, limit)
			if err != nil {
				if strings.Contains(err.Error(), "host") || strings.Contains(err.Error(), "端口") {
					return actool.Errorf("host 参数无效，请使用裸主机、主机:端口或完整 URL"), nil
				}
				return actool.Errorf("读取本任务流量失败：" + err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Errorf("本任务没有匹配的已录制流量；不跨任务读取，也不重新发包"), nil
			}
			draft := extractTrafficApplicationModel(rows, tr.Get)
			draft.Name = name

			saved := false
			var savedModel *db.ApplicationModel
			if a.Save {
				model, err := saveTrafficApplicationModel(s.m.pg, ri.TaskID, name, draft)
				if err != nil {
					return actool.Errorf("保存应用模型失败：" + err.Error()), nil
				}
				saved = true
				savedModel = &model
			}

			endpoints := draft.Endpoints
			objects := draft.Objects
			paramSet := map[string]struct{}{}
			for _, ep := range endpoints {
				for _, p := range ep.Params {
					paramSet[p] = struct{}{}
				}
			}
			paramNames := make([]string, 0, len(paramSet))
			for p := range paramSet {
				paramNames = append(paramNames, p)
			}
			sort.Strings(paramNames)

			out := map[string]any{
				"model_name":     name,
				"source":         "traffic",
				"scanned":        draft.Scanned,
				"parsed":         draft.Parsed,
				"skipped":        draft.Skipped,
				"endpoint_count": len(endpoints),
				"object_count":   len(objects),
				"endpoints":      endpoints,
				"objects":        objects,
				"param_names":    paramNames,
				"provenance":     draft.Provenance,
				"truncated":      draft.Truncated,
				"saved":          saved,
				"note": "这是流量推导候选，角色/租户/业务状态仍需人工或应用模型确认；" +
					"只读本地流量，不会自动执行差分请求，也不会产生 finding。",
			}
			if savedModel != nil {
				out["model"] = map[string]any{
					"id":         savedModel.ID,
					"name":       savedModel.Name,
					"source":     savedModel.Source,
					"provenance": savedModel.Provenance,
					"counts": map[string]int{
						"roles": len(savedModel.Roles), "tenants": len(savedModel.Tenants),
						"objects": len(savedModel.Objects), "states": len(savedModel.States),
						"invariants": len(savedModel.Invariants), "endpoints": len(savedModel.Endpoints),
					},
				}
			}
			return jsonResult(out)
		})
}

// extractTrafficApplicationModel turns exchange metadata plus request text into
// deduplicated, sorted candidates. Unreadable or malformed exchanges are counted
// as skipped; they never fail the whole extraction.
func extractTrafficApplicationModel(exchanges []traffic.ExchangeMeta, load func(string) (string, string, error)) trafficApplicationModelDraft {
	draft := trafficApplicationModelDraft{
		Name:       "traffic",
		Source:     "traffic",
		Endpoints:  []db.ApplicationEndpoint{},
		Objects:    []db.ApplicationObject{},
		Provenance: map[string]string{"endpoints": "traffic", "objects": "traffic"},
	}
	endpointIdx := map[string]int{}
	objectIdx := map[string]int{}
	for _, meta := range exchanges {
		draft.Scanned++
		if load == nil {
			draft.Skipped++
			continue
		}
		rawReq, _, err := load(meta.ID)
		if err != nil || strings.TrimSpace(rawReq) == "" {
			draft.Skipped++
			continue
		}
		ep, obj, err := extractTrafficEndpoint(meta, rawReq)
		if err != nil {
			draft.Skipped++
			continue
		}
		draft.Parsed++
		key := trafficEndpointKey(ep)
		if idx, ok := endpointIdx[key]; ok {
			existing := &draft.Endpoints[idx]
			existing.Params = mergeTrafficParams(existing.Params, ep.Params)
			if existing.Object == "" {
				existing.Object = ep.Object
			}
		} else {
			endpointIdx[key] = len(draft.Endpoints)
			draft.Endpoints = append(draft.Endpoints, ep)
		}
		if obj != nil {
			key := strings.ToLower(strings.TrimSpace(obj.Name))
			if idx, ok := objectIdx[key]; ok {
				if draft.Objects[idx].IDField == "" {
					draft.Objects[idx].IDField = obj.IDField
				}
			} else {
				objectIdx[key] = len(draft.Objects)
				draft.Objects = append(draft.Objects, *obj)
			}
		}
	}
	sort.Slice(draft.Endpoints, func(i, j int) bool {
		if draft.Endpoints[i].Path != draft.Endpoints[j].Path {
			return draft.Endpoints[i].Path < draft.Endpoints[j].Path
		}
		return draft.Endpoints[i].Method < draft.Endpoints[j].Method
	})
	for i := range draft.Endpoints {
		draft.Endpoints[i].Params = mergeTrafficParams(draft.Endpoints[i].Params, nil)
	}
	sort.Slice(draft.Objects, func(i, j int) bool { return draft.Objects[i].Name < draft.Objects[j].Name })
	if len(draft.Endpoints) > applicationModelTrafficMaxEndpoints {
		draft.Endpoints = draft.Endpoints[:applicationModelTrafficMaxEndpoints]
		draft.Truncated = true
	}
	if len(draft.Objects) > applicationModelTrafficMaxObjects {
		draft.Objects = draft.Objects[:applicationModelTrafficMaxObjects]
		draft.Truncated = true
	}
	return draft
}

func extractTrafficEndpoint(meta traffic.ExchangeMeta, rawRequest string) (db.ApplicationEndpoint, *db.ApplicationObject, error) {
	parsed, err := parseTrafficRequestRaw(rawRequest)
	if err != nil {
		return db.ApplicationEndpoint{}, nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(meta.Method))
	if method == "" {
		method = parsed.Method
	}
	if method == "" || method == "CONNECT" {
		return db.ApplicationEndpoint{}, nil, errors.New("请求方法不可用于接口建模")
	}
	path, segments := normalizeTrafficPath(trafficRequestPath(meta, parsed.Target))
	params := collectTrafficParams(meta, parsed, parsed.Target)
	objectName, idField := inferTrafficObject(segments, params)
	ep := db.ApplicationEndpoint{Method: method, Path: path, Object: objectName}
	if len(params) > 0 {
		ep.Params = params
	}
	var obj *db.ApplicationObject
	if objectName != "" {
		obj = &db.ApplicationObject{Name: objectName, IDField: idField}
	}
	return ep, obj, nil
}

func parseTrafficRequestRaw(raw string) (trafficParsedRequest, error) {
	var out trafficParsedRequest
	head, body := splitTrafficMessage(raw)
	if len(head) > applicationModelTrafficMaxHeadBytes {
		head = head[:applicationModelTrafficMaxHeadBytes]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return out, errors.New("请求为空")
	}
	fields := strings.Fields(strings.TrimSpace(lines[0]))
	if len(fields) < 2 {
		return out, errors.New("请求行无法解析")
	}
	out.Method = strings.ToUpper(fields[0])
	out.Target = fields[1]
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(key), "Content-Type") {
			out.ContentType = strings.TrimSpace(value)
		}
	}
	if len(body) > applicationModelTrafficMaxBodyBytes {
		out.BodyTruncated = true
		out.Body = []byte(body[:applicationModelTrafficMaxBodyBytes])
	} else {
		out.Body = []byte(body)
	}
	return out, nil
}

func splitTrafficMessage(raw string) (head, body string) {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[:i], raw[i+4:]
	}
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return raw, ""
}

func trafficRequestPath(meta traffic.ExchangeMeta, requestTarget string) string {
	if raw := strings.TrimSpace(meta.URL); raw != "" {
		if u, err := url.Parse(raw); err == nil && u.Path != "" {
			return u.Path
		}
	}
	if raw := strings.TrimSpace(meta.URLTemplate); raw != "" {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		if raw != "" {
			return raw
		}
	}
	target := strings.TrimSpace(requestTarget)
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			return u.Path
		}
	}
	return target
}

func normalizeTrafficPath(raw string) (string, []string) {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if decoded, err := url.PathUnescape(raw); err == nil {
		raw = decoded
	}
	parts := strings.Split(raw, "/")
	segments := make([]string, 0, len(parts))
	var b strings.Builder
	for _, part := range parts {
		if part == "" {
			continue
		}
		segment := part
		if isTrafficDigits(part) || uuidTrafficSegment.MatchString(part) {
			segment = "{id}"
		}
		if utf8.RuneCountInString(segment) > 80 {
			r := []rune(segment)
			segment = string(r[:80])
		}
		if b.Len()+1+len(segment) > applicationModelTrafficMaxPathLen {
			break
		}
		b.WriteByte('/')
		b.WriteString(segment)
		segments = append(segments, segment)
	}
	if b.Len() == 0 {
		return "/", segments
	}
	return b.String(), segments
}

func isTrafficDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func trafficQueryKeys(meta traffic.ExchangeMeta, requestTarget string) []string {
	raw := strings.TrimSpace(meta.URL)
	if raw == "" {
		raw = strings.TrimSpace(requestTarget)
	}
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return nil
	}
	keys := make([]string, 0)
	for key := range u.Query() {
		keys = append(keys, key)
	}
	return keys
}

func bodyParamKeys(contentType string, body []byte, truncated bool) []string {
	if len(body) == 0 || truncated {
		return nil
	}
	rawCT := strings.TrimSpace(contentType)
	mediaType := strings.ToLower(rawCT)
	if i := strings.Index(mediaType, ";"); i >= 0 {
		mediaType = strings.TrimSpace(mediaType[:i])
	}
	if mediaType == "" && bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		mediaType = "application/json"
	}
	switch {
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		var obj map[string]json.RawMessage
		if json.Unmarshal(body, &obj) != nil {
			return nil
		}
		keys := make([]string, 0, len(obj))
		for key := range obj {
			keys = append(keys, key)
		}
		return keys
	case mediaType == "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil
		}
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		return keys
	case mediaType == "multipart/form-data":
		_, params, err := mime.ParseMediaType(rawCT)
		if err != nil || params["boundary"] == "" {
			return nil
		}
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		keys := make([]string, 0)
		for len(keys) < applicationModelTrafficMaxParams {
			part, err := reader.NextPart()
			if err != nil {
				break
			}
			if name := part.FormName(); name != "" {
				keys = append(keys, name)
			}
			_ = part.Close()
		}
		return keys
	default:
		return nil
	}
}

func collectTrafficParams(meta traffic.ExchangeMeta, parsed trafficParsedRequest, requestTarget string) []string {
	set := map[string]struct{}{}
	add := func(key string) {
		key = strings.TrimSpace(key)
		if key == "" || isSensitiveParamName(key) {
			return
		}
		if utf8.RuneCountInString(key) > 64 {
			key = string([]rune(key)[:64])
		}
		set[key] = struct{}{}
	}
	for _, key := range trafficQueryKeys(meta, requestTarget) {
		add(key)
	}
	for _, key := range bodyParamKeys(parsed.ContentType, parsed.Body, parsed.BodyTruncated) {
		add(key)
	}
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	if len(out) > applicationModelTrafficMaxParams {
		out = out[:applicationModelTrafficMaxParams]
	}
	return out
}

func isSensitiveParamName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"password", "passwd", "pwd", "pass", "secret", "client_secret",
		"token", "access_token", "refresh_token", "id_token",
		"api_key", "apikey", "x-api-key", "session", "sessionid", "session_id",
		"auth", "credential", "credentials":
		return true
	}
	for _, needle := range []string{"password", "passwd", "secret", "authorization", "cookie", "token"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	for _, suffix := range []string{"_api_key", "_apikey", "_session"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func inferTrafficObject(segments, params []string) (string, string) {
	for i := len(segments) - 1; i > 0; i-- {
		if segments[i] != "{id}" {
			continue
		}
		resource := normalizeTrafficResource(segments[i-1])
		if resource == "" {
			continue
		}
		idField := "id"
		singular := singularTrafficResource(resource)
		for _, key := range []string{singular + "_id", resource + "_id", "id"} {
			if containsString(params, key) {
				idField = key
				break
			}
		}
		return resource, idField
	}
	return "", ""
}

func normalizeTrafficResource(segment string) string {
	resource := strings.ToLower(strings.TrimSpace(segment))
	if len(resource) < 2 || resource == "{id}" || strings.ContainsAny(resource, "{}. :") {
		return ""
	}
	if strings.HasPrefix(resource, "v") && isTrafficDigits(strings.TrimPrefix(resource, "v")) {
		return ""
	}
	switch resource {
	case "api", "rest", "graphql", "public", "static", "login", "logout",
		"auth", "oauth", "health", "status", "ping", "search", "export",
		"import", "index":
		return ""
	}
	for _, c := range resource {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return ""
		}
	}
	return resource
}

func singularTrafficResource(resource string) string {
	if strings.HasSuffix(resource, "ies") && len(resource) > 3 {
		return resource[:len(resource)-3] + "y"
	}
	if strings.HasSuffix(resource, "ses") && len(resource) > 3 {
		return resource[:len(resource)-2]
	}
	if strings.HasSuffix(resource, "s") && !strings.HasSuffix(resource, "ss") && len(resource) > 2 {
		return resource[:len(resource)-1]
	}
	return resource
}

func mergeTrafficParams(a, b []string) []string {
	set := map[string]struct{}{}
	for _, item := range a {
		if item = strings.TrimSpace(item); item != "" {
			set[item] = struct{}{}
		}
	}
	for _, item := range b {
		if item = strings.TrimSpace(item); item != "" {
			set[item] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for item := range set {
		out = append(out, item)
	}
	sort.Strings(out)
	if len(out) > applicationModelTrafficMaxParams {
		out = out[:applicationModelTrafficMaxParams]
	}
	return out
}

func trafficEndpointKey(ep db.ApplicationEndpoint) string {
	return strings.ToUpper(strings.TrimSpace(ep.Method)) + " " + strings.TrimSpace(ep.Path)
}

func saveTrafficApplicationModel(pg *db.DB, taskID int64, name string, draft trafficApplicationModelDraft) (db.ApplicationModel, error) {
	existing, err := pg.GetApplicationModel(taskID, name)
	if err != nil {
		return db.ApplicationModel{}, err
	}
	return pg.UpsertApplicationModel(mergeTrafficApplicationModel(existing, taskID, name, draft))
}

// mergeTrafficApplicationModel adds traffic candidates without removing or
// overwriting existing model content. Roles/tenants/states/invariants and any
// manually labeled provenance are preserved verbatim.
func mergeTrafficApplicationModel(existing *db.ApplicationModel, taskID int64, name string, draft trafficApplicationModelDraft) db.ApplicationModelInput {
	in := db.ApplicationModelInput{
		TaskID:     taskID,
		Name:       name,
		Objects:    append([]db.ApplicationObject(nil), draft.Objects...),
		Endpoints:  append([]db.ApplicationEndpoint(nil), draft.Endpoints...),
		Provenance: map[string]string{"endpoints": "traffic", "objects": "traffic"},
		Source:     "traffic",
	}
	if in.Objects == nil {
		in.Objects = []db.ApplicationObject{}
	}
	if in.Endpoints == nil {
		in.Endpoints = []db.ApplicationEndpoint{}
	}
	if existing == nil {
		return in
	}
	in.Platform = existing.Platform
	in.Roles = append([]db.ApplicationRole(nil), existing.Roles...)
	in.Tenants = append([]db.ApplicationTenant(nil), existing.Tenants...)
	in.States = append([]db.ApplicationState(nil), existing.States...)
	in.Invariants = append([]db.ApplicationInvariant(nil), existing.Invariants...)
	if in.Roles == nil {
		in.Roles = []db.ApplicationRole{}
	}
	if in.Tenants == nil {
		in.Tenants = []db.ApplicationTenant{}
	}
	if in.States == nil {
		in.States = []db.ApplicationState{}
	}
	if in.Invariants == nil {
		in.Invariants = []db.ApplicationInvariant{}
	}
	if source := strings.TrimSpace(existing.Source); source != "" {
		in.Source = source
	}
	provenance := map[string]string{}
	for key, value := range existing.Provenance {
		provenance[key] = value
	}
	for _, section := range []string{"endpoints", "objects"} {
		current := strings.ToLower(strings.TrimSpace(provenance[section]))
		// Keep manual (and any other explicit label) provenance; only fill an
		// empty or already-traffic label.
		if current == "" || current == "traffic" {
			provenance[section] = "traffic"
		}
	}
	in.Provenance = provenance

	mergedEndpoints := make([]db.ApplicationEndpoint, 0, len(existing.Endpoints)+len(draft.Endpoints))
	seenEP := map[string]bool{}
	for _, ep := range existing.Endpoints {
		mergedEndpoints = append(mergedEndpoints, ep)
		seenEP[trafficEndpointKey(ep)] = true
	}
	additions := make([]db.ApplicationEndpoint, 0)
	for _, ep := range draft.Endpoints {
		key := trafficEndpointKey(ep)
		if seenEP[key] {
			continue
		}
		seenEP[key] = true
		additions = append(additions, ep)
	}
	sort.Slice(additions, func(i, j int) bool {
		if additions[i].Path != additions[j].Path {
			return additions[i].Path < additions[j].Path
		}
		return additions[i].Method < additions[j].Method
	})
	in.Endpoints = append(mergedEndpoints, additions...)

	mergedObjects := make([]db.ApplicationObject, 0, len(existing.Objects)+len(draft.Objects))
	seenObjects := map[string]bool{}
	for _, obj := range existing.Objects {
		mergedObjects = append(mergedObjects, obj)
		seenObjects[strings.ToLower(strings.TrimSpace(obj.Name))] = true
	}
	objectAdditions := make([]db.ApplicationObject, 0)
	for _, obj := range draft.Objects {
		key := strings.ToLower(strings.TrimSpace(obj.Name))
		if key == "" || seenObjects[key] {
			continue
		}
		seenObjects[key] = true
		objectAdditions = append(objectAdditions, obj)
	}
	sort.Slice(objectAdditions, func(i, j int) bool { return objectAdditions[i].Name < objectAdditions[j].Name })
	in.Objects = append(mergedObjects, objectAdditions...)
	return in
}
